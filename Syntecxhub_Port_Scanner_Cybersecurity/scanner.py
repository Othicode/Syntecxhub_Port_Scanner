#!/usr/bin/env python3
"""
TCP Port Scanner with Multi-threading Support
A comprehensive port scanning tool with logging and exception handling
"""

import socket
import threading
import time
import argparse
import sys
from datetime import datetime
import logging

class PortScanner:
    def __init__(self, timeout=1.0, max_threads=100):
        """
        Initialize the port scanner
        
        Args:
            timeout: Socket connection timeout in seconds
            max_threads: Maximum number of concurrent threads
        """
        self.timeout = timeout
        self.max_threads = max_threads
        self.open_ports = []
        self.lock = threading.Lock()
        self.scan_counter = 0
        self.total_ports = 0
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('port_scan.log'),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)

    def resolve_host(self, host):
        """
        Resolve hostname to IP address
        
        Args:
            host: Hostname or IP address
            
        Returns:
            Resolved IP address
            
        Raises:
            socket.gaierror: If host cannot be resolved
        """
        try:
            ip = socket.gethostbyname(host)
            self.logger.info(f"Resolved {host} to {ip}")
            return ip
        except socket.gaierror as e:
            self.logger.error(f"Failed to resolve host {host}: {e}")
            raise

    def scan_port(self, host, port):
        """
        Scan a single port
        
        Args:
            host: Target host
            port: Port to scan
            
        Returns:
            Tuple of (port, status)
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((host, port))
                
                if result == 0:
                    # Try to get service banner
                    try:
                        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                        banner = sock.recv(1024).decode('utf-8', errors='ignore').split('\n')[0]
                    except:
                        banner = "Unknown service"
                    
                    return port, f"OPEN - {banner}"
                else:
                    return port, "CLOSED"
                    
        except socket.timeout:
            return port, "TIMEOUT"
        except Exception as e:
            return port, f"ERROR - {str(e)}"

    def worker(self, host, ports):
        """
        Worker thread function to scan multiple ports
        
        Args:
            host: Target host
            ports: List of ports to scan
        """
        for port in ports:
            result = self.scan_port(host, port)
            
            with self.lock:
                self.scan_counter += 1
                port_num, status = result
                
                if "OPEN" in status:
                    self.open_ports.append((port_num, status))
                    self.logger.info(f"Port {port_num}: {status}")
                else:
                    self.logger.debug(f"Port {port_num}: {status}")
                
                # Progress reporting
                if self.scan_counter % 10 == 0 or self.scan_counter == self.total_ports:
                    progress = (self.scan_counter / self.total_ports) * 100
                    print(f"\rProgress: {progress:.1f}% ({self.scan_counter}/{self.total_ports})", end="", flush=True)

    def scan_ports(self, host, ports):
        """
        Scan multiple ports using threading
        
        Args:
            host: Target host
            ports: List of ports to scan
            
        Returns:
            List of open ports with status
        """
        start_time = time.time()
        self.open_ports = []
        self.scan_counter = 0
        self.total_ports = len(ports)
        
        self.logger.info(f"Starting scan of {len(ports)} ports on {host}")
        
        # Split ports into chunks for threads
        chunk_size = max(1, len(ports) // self.max_threads)
        port_chunks = [ports[i:i + chunk_size] for i in range(0, len(ports), chunk_size)]
        
        threads = []
        for chunk in port_chunks:
            thread = threading.Thread(target=self.worker, args=(host, chunk))
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        end_time = time.time()
        scan_duration = end_time - start_time
        
        print(f"\nScan completed in {scan_duration:.2f} seconds")
        self.logger.info(f"Scan completed in {scan_duration:.2f} seconds")
        self.logger.info(f"Found {len(self.open_ports)} open ports")
        
        return self.open_ports

    def generate_port_range(self, start, end):
        """
        Generate a list of ports from start to end
        
        Args:
            start: Starting port number
            end: Ending port number
            
        Returns:
            List of port numbers
        """
        if not (1 <= start <= 65535 and 1 <= end <= 65535):
            raise ValueError("Ports must be between 1 and 65535")
        if start > end:
            raise ValueError("Start port cannot be greater than end port")
            
        return list(range(start, end + 1))

    def common_ports_scan(self, host):
        """
        Scan common ports
        
        Args:
            host: Target host
            
        Returns:
            List of open ports with status
        """
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 443, 993, 995,  # Common services
            1433, 1434, 3306, 3389, 5432,                 # Databases and RDP
            8080, 8443, 8888,                             # Web alternatives
            27017, 6379, 11211                           # NoSQL databases
        ]
        
        self.logger.info(f"Scanning {len(common_ports)} common ports on {host}")
        return self.scan_ports(host, common_ports)

def print_results(open_ports, host):
    """
    Print scan results in a formatted way
    
    Args:
        open_ports: List of open ports with status
        host: Target host
    """
    print(f"\n{'='*50}")
    print(f"SCAN RESULTS FOR: {host}")
    print(f"{'='*50}")
    
    if open_ports:
        print(f"{'Port':<8} {'Status':<20} {'Service'}")
        print(f"{'-'*50}")
        for port, status in sorted(open_ports):
            service_name = get_service_name(port)
            print(f"{port:<8} {status:<20} {service_name}")
    else:
        print("No open ports found")
    
    print(f"{'='*50}")

def get_service_name(port):
    """
    Get common service name for a port
    
    Args:
        port: Port number
        
    Returns:
        Service name
    """
    common_services = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 80: "HTTP", 110: "POP3", 443: "HTTPS",
        993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1434: "MSSQL",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
        8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
        27017: "MongoDB", 6379: "Redis", 11211: "Memcached"
    }
    return common_services.get(port, "Unknown")

def main():
    """Main function to handle command line arguments and execute scanning"""
    parser = argparse.ArgumentParser(
        description="TCP Port Scanner with Multi-threading",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s example.com
  %(prog)s 192.168.1.1 -p 80
  %(prog)s localhost -p 22,80,443
  %(prog)s example.com -r 1-1000 -t 50
  %(prog)s example.com --common
        """
    )
    
    parser.add_argument("host", help="Target hostname or IP address")
    parser.add_argument("-p", "--ports", help="Ports to scan (e.g., 80 or 22,80,443 or 1-1000)")
    parser.add_argument("-r", "--range", help="Port range (e.g., 1-1000)")
    parser.add_argument("-c", "--common", action="store_true", help="Scan common ports only")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Maximum threads (default: 100)")
    parser.add_argument("-T", "--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    
    args = parser.parse_args()
    
    # Setup logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    try:
        scanner = PortScanner(timeout=args.timeout, max_threads=args.threads)
        
        # Resolve host
        target_ip = scanner.resolve_host(args.host)
        
        # Determine which ports to scan
        if args.common:
            ports_to_scan = scanner.common_ports_scan(target_ip)
        elif args.ports:
            if '-' in args.ports:
                start, end = map(int, args.ports.split('-'))
                ports = scanner.generate_port_range(start, end)
                ports_to_scan = scanner.scan_ports(target_ip, ports)
            elif ',' in args.ports:
                ports = list(map(int, args.ports.split(',')))
                ports_to_scan = scanner.scan_ports(target_ip, ports)
            else:
                ports = [int(args.ports)]
                ports_to_scan = scanner.scan_ports(target_ip, ports)
        elif args.range:
            start, end = map(int, args.range.split('-'))
            ports = scanner.generate_port_range(start, end)
            ports_to_scan = scanner.scan_ports(target_ip, ports)
        else:
            # Default to common ports if no specific ports specified
            ports_to_scan = scanner.common_ports_scan(target_ip)
        
        # Print results
        print_results(ports_to_scan, args.host)
        
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()