"""TCP connect check of common ports. No banner probing, exploits or login attempts."""
import socket
from concurrent.futures import ThreadPoolExecutor

from .core import Finding

M = "Port Scanner"
PORTS = {
    21: ("FTP", "medium"), 22: ("SSH", "info"), 23: ("Telnet", "high"), 25: ("SMTP", "info"),
    53: ("DNS", "info"), 80: ("HTTP", "info"), 110: ("POP3", "low"), 143: ("IMAP", "low"),
    443: ("HTTPS", "info"), 445: ("SMB", "high"), 465: ("SMTPS", "info"), 587: ("Mail submission", "info"),
    993: ("IMAPS", "info"), 995: ("POP3S", "info"), 1433: ("MS SQL", "high"), 2082: ("cPanel", "low"),
    2083: ("cPanel TLS", "info"), 3306: ("MySQL", "high"), 3389: ("Remote Desktop", "high"),
    5432: ("PostgreSQL", "high"), 5900: ("VNC", "high"), 6379: ("Redis", "high"),
    8080: ("HTTP alternate", "low"), 8443: ("HTTPS alternate", "low"), 9200: ("Elasticsearch", "high"),
    27017: ("MongoDB", "high"),
}


def is_open(ip, port, timeout=1.5):
    try:
        with socket.create_connection((ip, port), timeout):
            return True
    except OSError:
        return False


def check(host, ports=PORTS):
    try:
        ip = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    except OSError as exc:
        return [Finding(M, "info", "Port check could not resolve the host", str(exc),
                        "Check the address.", host, confidence="Needs review")]
    with ThreadPoolExecutor(max_workers=8) as pool:
        states = list(pool.map(lambda p: is_open(ip, p), ports))
    found = []
    for port, opened in zip(ports, states):
        if opened:
            name, severity = ports[port]
            fix = ("No action needed if this service is intended." if severity == "info"
                   else "Close the port or limit it to trusted IPs with a firewall.")
            found.append(Finding(M, severity, f"Open port {port} ({name})", f"{ip}:{port} accepts connections.",
                                 fix, host, "A02" if severity != "info" else "",
                                 evidence="TCP connection succeeded"))
    if not found:
        found.append(Finding(M, "info", "No common ports found open", f"Checked {len(ports)} ports on {ip}.",
                             "A firewall may be filtering the connection.", host, confidence="Needs review"))
    return found
