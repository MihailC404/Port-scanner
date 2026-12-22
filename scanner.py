import argparse
import ipaddress
import json
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

TCP_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 8080]
UDP_PROBES = {
    53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
    123: b"\x1b" + 47 * b"\0",
    161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x71\xb4\xb5\x68\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
}


def is_alive(ip: str) -> bool:
    flag = "-n" if platform.system().lower() == "windows" else "-c"
    res = subprocess.run(["ping", flag, "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return res.returncode == 0


def check_tcp(ip: str, port: int) -> dict | None:
    try:
        with socket.create_connection((ip, port), timeout=0.6) as s:
            s.settimeout(0.8)
            if port in (80, 8080):
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            banner = s.recv(512).decode(errors="ignore").splitlines()
            service = socket.getservbyport(port, "tcp") if port < 1024 else "tcp-service"
            return {"port": port, "proto": "tcp", "service": service, "banner": banner[0][:60] if banner else ""}
    except OSError:
        return None


def check_udp(ip: str, port: int) -> dict | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.8)
            s.sendto(UDP_PROBES.get(port, b"\x00\x00"), (ip, port))
            data, _ = s.recvfrom(512)
            text = "".join(c for c in data.decode(errors="ignore") if c.isprintable())[:50]
            return {"port": port, "proto": "udp", "service": socket.getservbyport(port, "udp"), "banner": text or "OK"}
    except OSError:
        return None


def scan_host(ip: str, ports: list[int], use_udp: bool) -> dict:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except OSError:
        name = "unknown"

    with ThreadPoolExecutor(max_workers=40) as pool:
        tasks = [pool.submit(check_tcp, ip, p) for p in ports]
        if use_udp:
            tasks += [pool.submit(check_udp, ip, p) for p in UDP_PROBES]
        found = [t.result() for t in tasks if t.result()]

    found.sort(key=lambda x: (x["proto"], x["port"]))
    return {"ip": ip, "hostname": name, "ports": found}


def main():
    parser = argparse.ArgumentParser(description="Простой сканер сети")
    parser.add_argument("target", help="IP или подсеть (например, 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", help="Порты через запятую (например, 22,80,443)")
    parser.add_argument("--udp", action="store_true", help="Сканировать базовые UDP порты (53, 123, 161)")
    parser.add_argument("-o", "--output", help="Сохранить JSON-отчёт в файл")
    args = parser.parse_args()

    net = ipaddress.ip_network(args.target, strict=False)
    ips = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
    ports = [int(p) for p in args.ports.split(",")] if args.ports else TCP_PORTS

    with ThreadPoolExecutor(max_workers=50) as pool:
        alive = [ip for ip, ok in zip(ips, pool.map(is_alive, ips)) if ok]

    results = [scan_host(ip, ports, args.udp) for ip in alive]

    print(f"\nТопология сети: {args.target}\nLocalhost")
    for h in results:
        print(f" ├── {h['ip']} ({h['hostname']})")
        for p in h["ports"]:
            b = f" -> {p['banner']}" if p["banner"] else ""
            print(f" │    └── {p['port']}/{p['proto']} [{p['service']}]{b}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print(f"\nОтчёт сохранён: {args.output}")


if __name__ == "__main__":
    main()
