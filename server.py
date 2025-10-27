import json
import socket
import threading
from datetime import datetime
from typing import Dict, Tuple

# === Configuration ===
HOST = '127.0.0.1'
PORT = 9000
BUFFER = 65536
SERVER_LOG = 'server_log.json'

# === Global State ===
lock = threading.Lock()
clients: Dict[str, Tuple[socket.socket, tuple]] = {}  # username -> (conn, addr)
public_keys: Dict[str, str] = {}  # username -> public_key_pem


# === Utility Functions ===
def save_server_log(entry: dict):
    """Thread-safe append to server_log.json."""
    with lock:
        try:
            with open(SERVER_LOG, 'r', encoding='utf-8') as f:
                logs = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            logs = []

        logs.append(entry)
        with open(SERVER_LOG, 'w', encoding='utf-8') as f:
            json.dump(logs, f, indent=2)


def send_json(conn: socket.socket, obj: dict):
    """Send a JSON object followed by newline for framing."""
    data = (json.dumps(obj, separators=(",", ":")) + "\n").encode('utf-8')
    conn.sendall(data)


# === Client Handling ===
def handle_client(conn: socket.socket, addr):
    """Handle all messages for a connected client."""
    print(f"[server] Connection from {addr}")
    buffer = b""
    username = None

    try:
        while True:
            chunk = conn.recv(BUFFER)
            if not chunk:
                break

            buffer += chunk

            # Process full lines (newline-delimited JSON)
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line:
                    continue

                try:
                    msg = json.loads(line.decode('utf-8'))
                except Exception as e:
                    print('[server] Invalid JSON from', addr, e)
                    continue

                mtype = msg.get('type')

                if mtype == 'register':
                    username = msg.get('username')
                    pub = msg.get('public_key')

                    if username:
                        with lock:
                            clients[username] = (conn, addr)
                            if pub:
                                public_keys[username] = pub

                        print(f"[server] Registered {username} from {addr}")
                        send_json(conn, {'type': 'registered', 'username': username})

                elif mtype == 'request_pub':
                    target = msg.get('target')
                    pub = public_keys.get(target)
                    resp = {'type': 'pub_response', 'target': target, 'public_key': pub}
                    send_json(conn, resp)

                elif mtype in ('session_key', 'message'):
                    frm, to = msg.get('from'), msg.get('to')
                    payload = msg.get('payload')

                    entry = {
                        'timestamp': datetime.utcnow().isoformat() + 'Z',
                        'type': mtype,
                        'from': frm,
                        'to': to,
                        'payload': payload,
                    }
                    print(f"[server] {mtype} from {frm} -> {to}")
                    save_server_log(entry)

                    with lock:
                        recipient = clients.get(to)

                    if recipient:
                        try:
                            send_json(recipient[0], msg)
                        except Exception as e:
                            print('[server] Failed to forward to', to, e)
                    else:
                        print('[server] Recipient not connected:', to)

                else:
                    print('[server] Unknown message type:', mtype)

    except Exception as e:
        print('[server] Connection error:', e)

    finally:
        if username:
            with lock:
                clients.pop(username, None)
                public_keys.pop(username, None)

        try:
            conn.close()
        except Exception:
            pass

        print(f"[server] Connection closed {addr}")


# === Server Setup ===
def create_listening_socket(host=HOST, port=PORT):
    """Create, bind, and listen on a socket with safe reuse option."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    # Set SO_REUSEADDR safely (only if available)
    if hasattr(socket, 'SO_REUSEADDR'):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except Exception:
            pass  # ignore failures silently

    s.bind((host, port))
    s.listen()
    return s


def start_server(host=HOST, port=PORT):
    """Start the E2EE chat relay server."""
    s = create_listening_socket(host, port)
    bound = s.getsockname()
    print(f"[server] Listening on {bound[0]}:{bound[1]}")

    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        print('[server] Shutting down...')
    finally:
        s.close()


# === Entry Point ===
if __name__ == '__main__':
    start_server()
