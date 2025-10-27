import socket
import threading
import time

from server import create_listening_socket


def test_create_socket():
    s = create_listening_socket(host='127.0.0.1', port=0)
    addr = s.getsockname()
    print('Test socket bound to', addr)
    s.close()


if __name__ == '__main__':
    test_create_socket()
