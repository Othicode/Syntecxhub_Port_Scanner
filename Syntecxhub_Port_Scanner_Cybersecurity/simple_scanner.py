import socket

def scan_port(host, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except:
        return False

# Test on localhost
host = "localhost"
print(f"Scanning common ports on {host}...")

common_ports = [21, 22, 80, 443, 3306, 5432, 8000, 8080]

for port in common_ports:
    if scan_port(host, port):
        print(f"Port {port}: OPEN")
    else:
        print(f"Port {port}: CLOSED")