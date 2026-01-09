# bridge.py
from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer
import threading
import json
import time
import os
import uuid

class JsBridge:
    def __init__(self, callbacks, port=9999):
        self.port = port
        self.callbacks = callbacks
        # Use Burp API for logging
        self.stdout = callbacks.getStdout()
        self.task_queue = []
        self.results = {}
        self.cipher_map = {}
        # Path for the debug JSON file
        self.debug_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bridge_debug.json")
    
    def send_task_and_wait(self, payload, task_type="ENCRYPT", timeout=3):
        """
        Sends a task to JS and blocks until the result is returned or timeout.
        """
        task_id = str(uuid.uuid4())
        task = {
            "id": task_id,
            "type": task_type,
            "payload": payload
        }
        
        # 1. Push task to queue
        self.task_queue.append(task)
        self.log("TASK SENT: ID %s, Type %s" % (task_id, task_type))
        
        # 2. Wait for result (Polling results dict)
        start_time = time.time()
        while time.time() - start_time < timeout:
            if task_id in self.results:
                result = self.results.pop(task_id)
                self.log("TASK COMPLETED: ID %s" % task_id)
                return result
            time.sleep(0.1) # Check every 100ms
            
        self.log("TASK TIMEOUT: ID %s" % task_id)
        return None

    def log(self, message):
        """Write logs immediately to Burp's Output tab."""
        timestamp = time.strftime("%H:%M:%S")
        full_message = "[%s] %s\n" % (timestamp, message)
        self.stdout.write(full_message)
        # Flush ensures the message appears immediately in UI
        self.stdout.flush()

    def start_server(self):
        outer_self = self
        
        class BridgeHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                # Suppress default console logs
                pass

            def do_OPTIONS(self):
                # Mandatory for Chrome CORS preflight
                self.send_response(200)
                self.send_header('Access-Control-Allow-Origin', '*')
                self.send_header('Access-Control-Allow-Methods', 'POST, GET, OPTIONS')
                self.send_header('Access-Control-Allow-Headers', 'Content-Type')
                self.end_headers()

            def do_GET(self):
                # Endpoint 1: Task Polling for JS
                if self.path == "/task":
                    self.send_response(200)
                    self.send_header('Access-Control-Allow-Origin', '*')
                    self.send_header('Content-Type', 'application/json')
                    
                    if outer_self.task_queue:
                        response_data = json.dumps(outer_self.task_queue.pop(0))
                    else:
                        response_data = json.dumps({"type": "IDLE"})
                        
                    self.send_header('Content-Length', str(len(response_data)))
                    self.end_headers()
                    self.wfile.write(response_data)
                    self.wfile.flush()
                else:
                    self.send_error(404)

            def do_POST(self):
                try:
                    # Log every incoming POST path for debugging
                    outer_self.log("POST request to: " + self.path)
                    
                    content_length = int(self.headers.getheader('content-length', 0))
                    raw_body = self.rfile.read(content_length)
                    data = json.loads(raw_body)

                    response_body = '{"status":"failed"}'

                    # Endpoint 2: JS Reports data mappings
                    if self.path == "/report":
                        plain = data.get("plaintext")
                        cipher = data.get("ciphertext")
                        if plain and cipher:
                            outer_self.cipher_map[cipher] = plain
                            outer_self.log("SUCCESS: Received /report. Map count: %d" % len(outer_self.cipher_map))
                            response_body = '{"status":"ok","msg":"data_saved"}'
                        else:
                            outer_self.log("WARN: /report POST missing required fields")

                    # Endpoint 3: JS Returns result of a task
                    elif self.path == "/task":
                        task_id = data.get("id")
                        if task_id:
                            outer_self.results[task_id] = data.get("result")
                            outer_self.log("TASK: Result received for ID %s" % task_id)
                            response_body = '{"status":"ok"}'

                    # Send the JSON response back to client (curl/browser)
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Access-Control-Allow-Origin', '*')
                    self.send_header('Content-Length', str(len(response_body)))
                    self.end_headers()
                    self.wfile.write(response_body)
                    self.wfile.flush()

                except Exception as e:
                    outer_self.log("CRITICAL ERROR in do_POST: " + str(e))
                    self.send_response(500)
                    self.end_headers()

        def run_server():
            outer_self.log("Bridge Server Thread started on 127.0.0.1:" + str(self.port))
            try:
                self.server = HTTPServer(('127.0.0.1', self.port), BridgeHandler)
                self.server.serve_forever()
            except Exception as e:
                outer_self.log("Server Thread Crash: " + str(e))

        t = threading.Thread(target=run_server)
        t.daemon = True
        t.start()
        
        # Start file writer thread
        self._stop_event = threading.Event()
        self.debug_threading = threading.Thread(target=self._debug_writer)
        self.debug_threading.start()
    
    def stop_server(self):
        """Called to stop the server and release the port."""
        if self.server:
            self.log("Shutting down Bridge Server...")
            # shutdown() stops the serve_forever loop
            self.server.shutdown()
            # server_close() closes the socket
            self.server.server_close()
            self._stop_event.set()
            self.log("Bridge Server port released.")

    def _debug_writer(self):
        while True:
            if self._stop_event.is_set():
                break
            try:
                # Write to local file every 1s for manual inspection
                with open(self.debug_file, "w") as f:
                    json.dump({"cipher_map": self.cipher_map, "results": self.results}, f, indent=4)
            except: pass
            time.sleep(1)

    def get_plaintext(self, ciphertext):
        return self.cipher_map.get(ciphertext)