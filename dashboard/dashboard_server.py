"""
web server to provide XDP stats API for the dashboard
"""

from http.server import HTTPServer, SimpleHTTPRequestHandler
import json
import subprocess
import os
import struct
import socket
from datetime import datetime

# Auto-detect network interface (skip loopback)
def get_default_interface():
    try:
        result = subprocess.run(['ip', 'route', 'show', 'default'], capture_output=True, text=True)
        # Parse: "default via X.X.X.X dev INTERFACE ..."
        for part in result.stdout.split():
            if part not in ['default', 'via', 'dev', 'proto', 'scope', 'metric', 'src'] and not part[0].isdigit():
                idx = result.stdout.split().index('dev')
                return result.stdout.split()[idx + 1]
    except:
        pass
    return 'eth0'  # Fallback

INTERFACE = get_default_interface()

class StatsHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=os.path.dirname(__file__), **kwargs)
    
    def do_GET(self):
        if self.path == '/api/stats':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            
            stats = self.get_xdp_stats()
            self.wfile.write(json.dumps(stats).encode())
        
        elif self.path == '/api/flows':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            
            flows = self.get_flow_table()
            self.wfile.write(json.dumps(flows).encode())
            
        elif self.path == '/' or self.path == '/dashboard.html':
            self.path = '/dashboard.html'
            return SimpleHTTPRequestHandler.do_GET(self)
        else:
            return SimpleHTTPRequestHandler.do_GET(self)
    
    def do_POST(self):
        if self.path == '/api/start':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            result = self.start_xdp()
            self.wfile.write(json.dumps(result).encode())
        
        elif self.path == '/api/stop':
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            
            result = self.stop_xdp()
            self.wfile.write(json.dumps(result).encode())
    
    def get_xdp_stats(self):
        """Read stats from XDP BPF map"""
        try:
            # Find stats map ID
            result = subprocess.run(
                ['bpftool', 'map', 'show'],
                capture_output=True,
                text=True
            )
            
            map_id = None
            for line in result.stdout.split('\n'):
                if 'name stats' in line:
                    map_id = line.split(':')[0].strip()
                    break
            
            if not map_id:
                return {'total': 0, 'benign': 0, 'ddos': 0, 'dropped': 0}
            
            # Dump stats map
            result = subprocess.run(
                ['bpftool', 'map', 'dump', 'id', map_id, '-j'],
                capture_output=True,
                text=True
            )
            
            data = json.loads(result.stdout)
            
            # Parse formatted values
            stats = {'total': 0, 'benign': 0, 'ddos': 0, 'dropped': 0}
            for entry in data:
                if 'formatted' in entry:
                    key = entry['formatted']['key']
                    value = sum(v['value'] for v in entry['formatted']['values'])
                    
                    if key == 0:
                        stats['total'] = value
                    elif key == 1:
                        stats['benign'] = value
                    elif key == 2:
                        stats['ddos'] = value
                    elif key == 3:
                        stats['dropped'] = value
            
            return stats
            
        except Exception as e:
            print(f"Error reading stats: {e}")
            return {'total': 0, 'benign': 0, 'ddos': 0, 'dropped': 0}
    
    def get_flow_table(self):
        """Read flow table from BPF map"""
        try:
            # Find flow_table map ID
            result = subprocess.run(
                ['bpftool', 'map', 'show'],
                capture_output=True,
                text=True
            )
            
            map_id = None
            for line in result.stdout.split('\n'):
                if 'name flow_table' in line:
                    map_id = line.split(':')[0]
                    break
            
            if not map_id:
                return {'flows': []}
            
            # Dump flow table
            result = subprocess.run(
                ['bpftool', 'map', 'dump', 'id', map_id, '-j'],
                capture_output=True,
                text=True
            )
            
            if result.returncode != 0:
                return {'flows': []}
            
            data = json.loads(result.stdout)
            flows = []
            
            # Parse flow entries (limited to recent 50 flows)
            for entry in data[:50]:
                try:
                    if 'key' in entry and 'value' in entry:
                        # Parse key (flow_key struct)
                        key_bytes = bytes([int(b, 16) for b in entry['key']])
                        src_ip = socket.inet_ntoa(key_bytes[0:4])
                        dst_ip = socket.inet_ntoa(key_bytes[4:8])
                        src_port = struct.unpack('!H', key_bytes[8:10])[0]
                        dst_port = struct.unpack('!H', key_bytes[10:12])[0]
                        protocol = key_bytes[12]
                        
                        # Parse value (flow_stats struct) WHERE first bytes contain packet counts
                        value_bytes = bytes([int(b, 16) for b in entry['value'][:32]])
                        fwd_packets = struct.unpack('I', value_bytes[0:4])[0]
                        
                
                        # only allowed flows are labeled BENIGN (<20 packets are allowed)
                        result_class = 'BENIGN'
                        
                        flows.append({
                            'src_ip': src_ip,
                            'src_port': src_port,
                            'dst_ip': dst_ip,
                            'dst_port': dst_port,
                            'protocol': 'TCP' if protocol == 6 else 'UDP' if protocol == 17 else 'OTHER',
                            'timestamp': datetime.now().strftime('%H:%M:%S'),
                            'result': result_class,
                            'packets': fwd_packets
                        })
                except Exception as e:
                    continue
            
            return {'flows': flows}
            
        except Exception as e:
            print(f"Error reading flows: {e}")
            return {'flows': []}
    
    def start_xdp(self):
        """Start XDP program"""
        try:
            script_dir = os.path.dirname(os.path.abspath(__file__))
            os.chdir(os.path.join(script_dir, '..', 'ebpf_ddos'))
            result = subprocess.run([
                'ip', 'link', 'set', 'dev', INTERFACE, 
                'xdp', 'obj', 'xdp_ddos_detector.o', 'sec', 'xdp'
            ], capture_output=True, text=True)
            
            if result.returncode == 0:
                return {'status': 'success', 'message': 'XDP program started'}
            else:
                return {'status': 'error', 'message': result.stderr}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def stop_xdp(self):
        """Stop XDP program"""
        try:
            result = subprocess.run([
                'ip', 'link', 'set', 'dev', INTERFACE, 'xdp', 'off'
            ], capture_output=True, text=True)
            
            if result.returncode == 0:
                return {'status': 'success', 'message': 'XDP program stopped'}
            else:
                return {'status': 'error', 'message': result.stderr}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def log_message(self, format, *args):
        """Suppress log messages"""
        pass

def main():
    # ebpf_ddos directory uses a relative path
    script_dir = os.path.dirname(os.path.abspath(__file__))
    ebpf_ddos_dir = os.path.join(script_dir, '..', 'ebpf_ddos')
    os.chdir(ebpf_ddos_dir)
    
    port = 8080
    server = HTTPServer(('0.0.0.0', port), StatsHandler)
    
    print("="*60)
    print("XDP DDoS Detector - Web Dashboard Server")
    print("="*60)
    
    # Auto start XDP on dashboard launch (fresh stats)
    print(f"\nInitializing XDP program on interface: {INTERFACE}")
    try:
        # Unload any existing XDP
        subprocess.run(['ip', 'link', 'set', 'dev', INTERFACE, 'xdp', 'off'], 
                      capture_output=True, text=True)
        
        # Load fresh XDP program
        result = subprocess.run([
            'ip', 'link', 'set', 'dev', INTERFACE, 
            'xdp', 'obj', 'xdp_ddos_detector.o', 'sec', 'xdp'
        ], capture_output=True, text=True)
        
        if result.returncode == 0:
            print("XDP program loaded successfully")
            print("Starting fresh packet capture from 0")
        else:
            print("Warning: Could not load XDP program")
            print("You can load it manually using the Start button in dashboard")
    except Exception as e:
        print(f"Warning: XDP initialization failed: {e}")
        print("You can load it manually using the Start button in dashboard")
    
    print(f"\nServer running at: http://localhost:{port}")
    print(f"Dashboard: http://localhost:{port}/dashboard.html")
    print("\nPress Ctrl+C to stop the server")
    print("="*60)
    
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n\nStopping server...")
        print("Unloading XDP program...")
        try:
            subprocess.run(['ip', 'link', 'set', 'dev', INTERFACE, 'xdp', 'off'], 
                          capture_output=True, text=True)
            print("XDP program unloaded")
        except:
            pass
        print("Server stopped.")
        server.shutdown()

if __name__ == '__main__':
    main()
