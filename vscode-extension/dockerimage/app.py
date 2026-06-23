from flask import Flask, request, jsonify
import nmap
import time
import logging
from functools import wraps


app = Flask(__name__)

# Cache to store checked IP addresses with timestamps
cache_expiration_seconds = 3600  # Cache results for 1 hour
checked_ip_addresses = {}

# API key
API_KEY = ["7EAqqcunfx1XWLMSpgtdjR04n", "Rli3mFrY3uusMVlKtuYKfi6qr", "NwIfQmlSyczrsCJ5X8vWpowUt", "u8daHOH6xqlvKNxLLkHokaqT5"]

nm = nmap.PortScanner()

logging.basicConfig(level=logging.DEBUG)

# Decorator to check the API key
def api_key_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('apiKey')  # Get the api_key from headers
        if not api_key or api_key not in API_KEY:
            logging.error("Invalid or missing API key")
            return jsonify({'error': 'Invalid or missing API key'}), 403
        return f(*args, **kwargs)
    return decorated_function


#all_port
@app.route('/check_ip', methods=['POST'])
@api_key_required
def check_ip():
    ip = request.json.get('ip')
    
    if not ip:
        logging.error("No IP provided in the request")
        return jsonify({'error': 'No IP provided'}), 400
    
    current_time = time.time()

    # Check if the IP is in the cache 
    if ip in checked_ip_addresses:
        cached_result, cached_time = checked_ip_addresses[ip]
        if current_time - cached_time < cache_expiration_seconds:
            logging.info(f"Returning cached result for IP: {ip}")
            return jsonify({'is_alive': cached_result})
    
    try:
        logging.info(f"Running nmap scan for IP: {ip}")
        
        # Use nmap to scan the IP address
        scan_result = nm.scan(hosts=ip, arguments='-Pn --top-ports 20') # adjust as needed 
        logging.debug(f"nmap scan result for {ip}: {scan_result}")
        
        # Check if the host was scanned
        if 'scan' not in scan_result or ip not in scan_result['scan']:
            logging.error(f"Scan did not complete or no results for IP: {ip}")
            return jsonify({'is_alive': False, 'message': 'Scan did not complete or no results for IP'}), 500
        
        # Analyze port states to determine if the host is up or down
        host_state = scan_result['scan'][ip]['status']['state']  # "up" or "down"
        port_info = scan_result['scan'][ip].get('tcp', {})
        
        # Determine if any ports are open
        open_ports = [port for port, state in port_info.items() if state['state'] == 'open']
        filtered_ports = [port for port, state in port_info.items() if state['state'] == 'filtered']
        
        # Infer if the host is up or down based on port states
        if open_ports:
            is_alive = True  # Host is up if at least one port is open
        elif filtered_ports and len(filtered_ports) == len(port_info):
            is_alive = False  # If all ports are filtered, consider it as down
        else:
            is_alive = host_state == 'up'  # Fallback to nmap's reported host state
        
        # Cache the result with the current timestamp
        checked_ip_addresses[ip] = (is_alive, current_time)
        
        logging.info(f"IP {ip} is alive: {is_alive}")
        return jsonify({'is_alive': is_alive})
    
    except Exception as e:
        logging.error(f"Error during nmap scan for {ip}: {str(e)}")
        return jsonify({'error': str(e)}), 500

# specifiied port
@app.route('/check_ip_port', methods=['POST'])
@api_key_required
def check_ip_with_port():
    ip = request.json.get('ip')
    port = request.json.get('port')
    
    if not ip or not port:
        logging.error("IP or Port not provided in the request")
        return jsonify({'error': 'IP or Port not provided'}), 400
    
    current_time = time.time()
    
    # Cache key is a combination of IP and Port
    cache_key = f"{ip}:{port}"

    # Check if the IP and Port is in the cache
    if cache_key in checked_ip_addresses:
        cached_result, cached_time = checked_ip_addresses[cache_key]
        if current_time - cached_time < cache_expiration_seconds:
            logging.info(f"Returning cached result for IP: {ip}, Port: {port}")
            return jsonify({'is_alive': cached_result})
    
    try:
        logging.info(f"Running nmap scan for IP: {ip}, Port: {port}")
        
        scan_result = nm.scan(hosts=ip, ports=port, arguments='-Pn')  # Scan only the specified port
        logging.debug(f"nmap scan result for {ip}:{port}: {scan_result}")
        
        # Check if the host was scanned
        if 'scan' not in scan_result or ip not in scan_result['scan']:
            logging.error(f"Scan did not complete or no results for IP: {ip}, Port: {port}")
            return jsonify({'is_alive': False, 'message': 'Scan did not complete or no results for IP/Port'}), 500
        
        # Analyze port state to determine if the host is up or down
        port_info = scan_result['scan'][ip].get('tcp', {}).get(int(port), {})
        port_state = port_info.get('state', 'closed')  # Default to 'closed' if not found
        
        # Infer if the host is up based on the port state
        is_alive = port_state == 'open'
        
        # Cache the result with the current timestamp
        checked_ip_addresses[cache_key] = (is_alive, current_time)
        
        logging.info(f"IP {ip} on Port {port} is alive: {is_alive}")
        return jsonify({'is_alive': is_alive, 'port_state': port_state})
    
    except Exception as e:
        logging.error(f"Error during nmap scan for {ip}:{port}: {str(e)}")
        return jsonify({'error': str(e)}), 500

#check api_key
@app.route('/validate_api_key', methods=['POST'])
@api_key_required
def valid_api():
    return jsonify({'message': 'API key is valid'}), 200


@app.route('/', methods=['GET'])
def hello():
    return 'Infrastructure as Code'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=9090, debug=True)
