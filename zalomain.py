from zlapi.models import *
from zlapi import ZaloAPI
import json
from flask import Flask, request, abort
import time
from collections import deque
from threading import Lock
import logging
from logging.handlers import RotatingFileHandler
import sys
import io
import os
from werkzeug.exceptions import HTTPException

class ZaloMain(ZaloAPI):
	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
	
	def onMessage(self, mid, author_id, message, message_object, thread_id, thread_type):
		print(f"New message from {author_id} in thread {thread_id}: {message}")

try:
	with open("config.json", "r") as f:
		config = json.load(f)
except Exception as e:
	print(f"Failed to load config.json: {e}")
	exit(1)
imei = config.get("imei")
cookies = config.get("cookies", {})
port = config.get("port", 8080)
try:
	client = ZaloMain("<phone>", "<password>", imei=imei, cookies=cookies)
except Exception as e:
	print(f"Failed to initialize ZaloMain: {e}")
	exit(1)
app = Flask(__name__)

# Logging setup: console + rotating file
logger = logging.getLogger("zalomain")
logger.setLevel(logging.INFO)
if not logger.handlers:
	# Console handler: wrap stderr with UTF-8 encoder and replace errors to avoid UnicodeEncodeError on Windows consoles
	console_stream = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace', line_buffering=True)
	ch = logging.StreamHandler(stream=console_stream)
	ch.setLevel(logging.INFO)
	# File handler with explicit UTF-8 encoding
	# Use configured absolute path if available, otherwise fall back to local file
	log_path = "d:\\PrjCode\\nxb\\zalomain.log"
	try:
		# ensure directory exists; if not, fallback
		log_dir = os.path.dirname(log_path)
		if not os.path.isdir(log_dir):
			raise FileNotFoundError()
	except Exception:
		log_path = os.path.join(os.path.dirname(__file__), "zalomain.log")
	fh = RotatingFileHandler(log_path, maxBytes=5*1024*1024, backupCount=3, encoding='utf-8')
	fh.setLevel(logging.INFO)
	fmt = logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
	ch.setFormatter(fmt)
	fh.setFormatter(fmt)
	logger.addHandler(ch)
	logger.addHandler(fh)

# Rate limit configuration (requests per window)
RATE_LIMITS = {
	"per_ip": {"limit": 10, "window": 60},    # 10 requests per 60 seconds per IP
	"per_key": {"limit": 5, "window": 60},    # 5 requests per 60 seconds per auth_key
}

_rate_store_ip = {}    # ip -> deque[timestamps]
_rate_store_key = {}   # key -> deque[timestamps]
_rate_lock = Lock()

def _check_and_update_rate(store, key, limit, window):
	now = time.time()
	with _rate_lock:
		dq = store.get(key)
		if dq is None:
			dq = deque()
			store[key] = dq
		# remove old timestamps
		while dq and dq[0] <= now - window:
			dq.popleft()
		if len(dq) >= limit:
			retry_after = int(window - (now - dq[0])) if dq else window
			logger.warning("Rate limit exceeded for %s (limit=%s/window=%ss)", key, limit, window)
			return False, retry_after
		dq.append(now)
		logger.debug("Rate allowed for %s (count=%s/%s)", key, len(dq), limit)
		return True, None

# DDOS / burst protection (simple in-memory)
DDOS_CONFIG = {
	"burst_limit": 20,     # requests
	"burst_window": 10,    # seconds
	"block_duration": 300, # seconds to block when burst detected
}
_ddos_store = {}    # ip -> deque[timestamps] for burst detection
_blocked_ips = {}   # ip -> unblock_timestamp

def _cleanup_unblocked(ip):
	until = _blocked_ips.get(ip)
	if until and time.time() >= until:
		_blocked_ips.pop(ip, None)
		_ddos_store.pop(ip, None)
		logger.info("Unblocked IP %s after block duration", ip)

def _is_blocked(ip):
	until = _blocked_ips.get(ip)
	if until:
		if time.time() >= until:
			_blocked_ips.pop(ip, None)
			logger.info("Auto-unblocking IP %s", ip)
			return False
		return True
	return False

def _record_ddos_request(ip):
	now = time.time()
	with _rate_lock:
		dq = _ddos_store.get(ip)
		if dq is None:
			dq = deque()
			_ddos_store[ip] = dq
		while dq and dq[0] <= now - DDOS_CONFIG["burst_window"]:
			dq.popleft()
		dq.append(now)
		if len(dq) >= DDOS_CONFIG["burst_limit"]:
			# block IP
			until = now + DDOS_CONFIG["block_duration"]
			_blocked_ips[ip] = until
			logger.warning("DDOS block: IP %s blocked for %s seconds (burst %s reqs in %ss)", ip, DDOS_CONFIG["block_duration"], len(dq), DDOS_CONFIG["burst_window"])
			return False, int(DDOS_CONFIG["block_duration"])
		return True, None

# HTTP request/response logging
@app.before_request
def _log_request_start():
	request.environ["start_time"] = time.time()
	ip = request.remote_addr or request.environ.get("REMOTE_ADDR", "unknown")

	if _is_blocked(ip):
		until = _blocked_ips.get(ip, 0)
		retry_after = max(0, int(until - time.time()))
		logger.warning("Rejected request from blocked IP %s (retry after %ss)", ip, retry_after)
		abort(429, f"Too many requests (temporarily blocked). Retry after {retry_after} seconds")

	allowed, retry = _record_ddos_request(ip)
	if not allowed:
		abort(429, f"Too many requests (temporarily blocked). Retry after {retry} seconds")

	try:
		payload = request.get_json(silent=True)
	except Exception:
		payload = None
	preview = None
	if isinstance(payload, dict):
		preview = {k: (v if isinstance(v, (str, int, float)) else "<complex>") for k, v in list(payload.items())[:5]}
	else:
		preview = str(payload)[:200] if payload is not None else None
	logger.info("HTTP %s %s from %s payload=%s", request.method, request.path, ip, preview)

@app.after_request
def _log_request_end(response):
	start = request.environ.get("start_time")
	duration = (time.time() - start) if start else 0
	ip = request.remote_addr or request.environ.get("REMOTE_ADDR", "unknown")
	logger.info("HTTP %s %s -> %s (%s) %.3fs", request.method, request.path, response.status_code, ip, duration)
	return response

@app.errorhandler(Exception)
def _handle_exception(e):
	# HTTPExceptions are expected client errors; log at warning and return original message
	if isinstance(e, HTTPException):
		logger.warning("HTTP exception: %s %s from %s", e.code, getattr(e, "description", ""), request.remote_addr)
		return e
	# Unexpected exceptions -> log stack and return generic 500
	logger.exception("Unhandled exception during request %s %s from %s", request.method, request.path, request.remote_addr)
	return {"error": "Internal server error"}, 500

@app.route('/api/send', methods=['POST'])
def send_message():
	data = request.json
	if not isinstance(data, dict):
		abort(400, "Invalid JSON payload")

	client_ip = request.remote_addr or request.environ.get("REMOTE_ADDR", "unknown")
	auth_key = data.get("auth_key")

	ok, retry = _check_and_update_rate(_rate_store_ip, client_ip, RATE_LIMITS["per_ip"]["limit"], RATE_LIMITS["per_ip"]["window"])
	if not ok:
		logger.info("Rate limit hit: IP %s blocked for %s seconds", client_ip, retry)
		abort(429, f"Too many requests from this IP. Retry after {retry} seconds")

	key_id = f"key:{auth_key}" if auth_key else f"anon:{client_ip}"
	ok, retry = _check_and_update_rate(_rate_store_key, key_id, RATE_LIMITS["per_key"]["limit"], RATE_LIMITS["per_key"]["window"])
	if not ok:
		logger.info("Rate limit hit: key %s blocked for %s seconds", key_id, retry)
		abort(429, f"Too many requests for this key. Retry after {retry} seconds")

	data = request.json
	recipient = data.get("linkgroup") or data.get("sdt")
	message = data.get("message")
	with open("config.json", "r") as f:
		config = json.load(f)
	master_key = config.get("master_key")
	
	# Auth logging
	logger.info("Auth attempt from %s using key=%s", client_ip, "<present>" if auth_key else "<missing>")
	if auth_key != master_key:
		logger.warning("Auth failed for key=%s from %s", auth_key, client_ip)
		abort(403, "Invalid auth_key")
	logger.info("Auth success for request from %s", client_ip)

	if message is None or message.strip() == "":
		abort(400, "Message cannot be empty")
	if recipient is None:
		abort(400, "Missing 'linkgroup' or 'sdt'")

	# Send logic with error logging
	if recipient.isdigit():
		try:
			data_zalo = client.fetchPhoneNumber(recipient)
		except Exception:
			logger.exception("Failed to fetch phone number info for %s", recipient)
			abort(500, "Failed to fetch user info")
		target = data_zalo.uid
		if target is None:
			logger.warning("User not found for phone %s", recipient)
			abort(404, "User not found")
		try:
			message = Message(text=message)
			data_msg = client.sendMessage(message, target, thread_type=ThreadType.USER)
		except Exception:
			logger.exception("Failed to send message to user %s (phone=%s)", target, recipient)
			abort(500, "Failed to send message")
		if getattr(data_msg, "msgId", None) is None:
			logger.error("Send returned no msgId for user %s (phone=%s)", target, recipient)
			abort(500, "Failed to send message")
	elif recipient.startswith("https://zalo.me/g/"):
		try:
			data_zalo = client.fetchGroupInfoLink(recipient)
		except Exception:
			logger.exception("Failed to fetch group info for %s", recipient)
			abort(500, "Failed to fetch group info")
		if data_zalo.groupId is None:
			logger.warning("Group not found for link %s", recipient)
			abort(404, "Group not found")
		target_id = data_zalo.groupId
		try:
			message = Message(text=message)
			data_msg = client.sendMessage(message, target_id, thread_type=ThreadType.GROUP)
		except Exception:
			logger.exception("Failed to send message to group %s (id=%s)", recipient, target_id)
			abort(500, "Failed to send message")
		if getattr(data_msg, "msgId", None) is None:
			logger.error("Send returned no msgId for group %s (id=%s)", recipient, target_id)
			abort(500, "Failed to send message")
	else:
		abort(400, "Invalid 'linkgroup' or 'sdt'")

	# Log success
	logger.info("Message sent successfully: mid=%s target=%s requester=%s", getattr(data_msg, "msgId", None), recipient, client_ip)
	return {"status": "success", "mid": getattr(data_msg, "msgId", None)}

if __name__ == '__main__':
	app.run(host='0.0.0.0', port=port)