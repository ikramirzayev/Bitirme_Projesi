import os
import uuid
import subprocess
import xml.etree.ElementTree as ET

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))


def parse_nmap_xml(xml_file):
    tree = ET.parse(xml_file)
    root = tree.getroot()
    hosts_result = []
    for host in root.findall('host'):
        ip_addr = host.find("address").get("addr")
        ports_result = []
        for port in host.findall("ports/port"):
            port_id = port.get("portid")
            state = port.find("state").get("state")
            service_elem = port.find("service")
            service = service_elem.get("name") if service_elem is not None else "Unknown"
            product = service_elem.get("product") if service_elem is not None else None
            version = service_elem.get("version") if service_elem is not None else None
            scripts_result = []
            for script in port.findall("script"):
                scripts_result.append({
                    "id": script.get("id"),
                    "output": script.get("output"),
                })
            ports_result.append({
                "port": port_id,
                "state": state,
                "service": service,
                "product": product,
                "version": version,
                "scripts": scripts_result,
            })
        hosts_result.append({
            "ip": ip_addr,
            "ports": ports_result,
        })
    return {
        "target": hosts_result[0]["ip"] if hosts_result else None,
        "hosts": hosts_result,
    }

NMAP_FLAGS = {
    "quick": ["-T4"],
    "standard": ["-sV", "-T4"],
    "deep": ["-sV", "--version-intensity", "9", "-sC", "--script", "vuln", "-T4", "-v"],
}


def run_nmap(target, profile="deep", ports="3000,8081", top_ports=1000, host_timeout_sec=480):
    args = NMAP_FLAGS.get(profile, NMAP_FLAGS["deep"])
    output_file = os.path.join(CURRENT_DIR, f"nmap_output_{uuid.uuid4().hex}.xml")

    cmd = ["nmap", *args]
    if ports:
        cmd += ["-p", ports]
    else:
        cmd += ["--top-ports", str(top_ports)]
    cmd += ["--host-timeout", f"{host_timeout_sec}s"]
    cmd += ["-oX", output_file, target]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        if os.path.exists(output_file):
            os.remove(output_file)
        return {
            "error": True,
            "message": "The Nmap scan timed out.",
            "stderr": "",
        }

    if result.returncode != 0:
        if os.path.exists(output_file):
            os.remove(output_file)
        return {
            "error": True,
            "message": "An error occurred while running Nmap.",
            "stderr": result.stderr,
        }

    try:
        return parse_nmap_xml(output_file)
    finally:
        if os.path.exists(output_file):
            os.remove(output_file)


if __name__ == "__main__":
    import json
    print(json.dumps(run_nmap("127.0.0.1"), indent=2, ensure_ascii=False))