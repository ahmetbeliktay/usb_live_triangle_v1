"""Çapraz platform canlı sistem verileri (sistem özeti, işlemler, ağ bağlantıları)."""

import csv
import getpass
import io
import platform
import socket
from datetime import datetime
from typing import Any, Dict, List

from utils.audit import AuditLogger
from utils.system import get_os_type, is_admin, run_subprocess


def _get_local_ips() -> List[str]:
    """Bilgisayarın yerel IPv4 adreslerini dış ağa paket göndermeden belirler."""
    ips = set()
    hostname = socket.gethostname()
    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except OSError:
        pass
    return sorted(ips) if ips else ["127.0.0.1"]


def collect_system_info(audit: AuditLogger) -> Dict[str, Any]:
    """Temel işletim sistemi, kullanıcı ve donanım özet bilgilerini toplar."""
    now_local = datetime.now().astimezone()
    info = {
        "hostname": socket.gethostname(),
        "os_type": get_os_type(),
        "os_platform": platform.platform(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor() or "Bilinmiyor",
        "current_user": getpass.getuser(),
        "is_admin": "Evet" if is_admin() else "Hayır",
        "local_ips": ", ".join(_get_local_ips()),
        "collection_time": now_local.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "python_version": platform.python_version(),
    }
    audit.info(f"Sistem bilgisi toplandı: {info['hostname']} ({info['os_platform']})")
    return info


def collect_processes(audit: AuditLogger) -> List[Dict[str, Any]]:
    """O anda çalışan süreçleri (processes) toplar."""
    os_type = get_os_type()
    processes: List[Dict[str, Any]] = []

    if os_type == "windows":
        rc, stdout, stderr = run_subprocess(["tasklist", "/FO", "CSV", "/NH"], timeout=30)
        if rc != 0:
            audit.warning(f"Çalışan işlemler alınamadı (tasklist): {stderr.strip()}")
            return processes
        reader = csv.reader(io.StringIO(stdout))
        for row in reader:
            if len(row) < 5:
                continue
            processes.append(
                {
                    "pid": row[1].strip(),
                    "name": row[0].strip(),
                    "user_or_session": row[2].strip(),
                    "memory": row[4].strip(),
                    "command": row[0].strip(),
                }
            )
    else:
        rc, stdout, stderr = run_subprocess(
            ["ps", "-eo", "pid=,user=,pmem=,comm=,args="], timeout=30
        )
        if rc != 0:
            audit.warning(f"Çalışan işlemler alınamadı (ps): {stderr.strip()}")
            return processes
        for line in stdout.splitlines():
            parts = line.strip().split(None, 4)
            if len(parts) < 4:
                continue
            processes.append(
                {
                    "pid": parts[0],
                    "name": parts[3],
                    "user_or_session": parts[1],
                    "memory": f"{parts[2]}%",
                    "command": parts[4] if len(parts) > 4 else parts[3],
                }
            )

    audit.info(f"Çalışan işlemler: {len(processes)} süreç listelendi.")
    return processes


def collect_network_connections(audit: AuditLogger) -> List[Dict[str, Any]]:
    """Aktif ağ bağlantılarını ve dinleyen portları toplar."""
    os_type = get_os_type()
    connections: List[Dict[str, Any]] = []

    if os_type == "windows":
        rc, stdout, stderr = run_subprocess(["netstat", "-ano"], timeout=30)
        if rc != 0:
            audit.warning(f"Ağ bağlantıları alınamadı (netstat): {stderr.strip()}")
            return connections
        for line in stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            proto = parts[0].upper()
            if proto == "TCP" and len(parts) >= 5:
                connections.append(
                    {
                        "protocol": proto,
                        "local_address": parts[1],
                        "remote_address": parts[2],
                        "state": parts[3],
                        "pid": parts[4],
                    }
                )
            elif proto == "UDP" and len(parts) >= 4:
                connections.append(
                    {
                        "protocol": proto,
                        "local_address": parts[1],
                        "remote_address": parts[2],
                        "state": "STATELESS",
                        "pid": parts[3],
                    }
                )
    elif os_type == "linux":
        rc, stdout, stderr = run_subprocess(["ss", "-tunap"], timeout=30)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 6:
                    continue
                connections.append(
                    {
                        "protocol": parts[0].upper(),
                        "local_address": parts[4],
                        "remote_address": parts[5],
                        "state": parts[1],
                        "pid": parts[6] if len(parts) > 6 else "",
                    }
                )
        else:
            audit.warning(f"Linux 'ss' komutu başarısız ({stderr.strip()}); netstat deneniyor.")
            rc2, out2, _ = run_subprocess(["netstat", "-tunap"], timeout=30)
            if rc2 == 0:
                for line in out2.splitlines():
                    parts = line.split()
                    if parts and parts[0].lower().startswith(("tcp", "udp")) and len(parts) >= 6:
                        connections.append(
                            {
                                "protocol": parts[0].upper(),
                                "local_address": parts[3],
                                "remote_address": parts[4],
                                "state": parts[5] if parts[0].lower().startswith("tcp") else "STATELESS",
                                "pid": parts[6] if len(parts) > 6 else "",
                            }
                        )
    else:
        # macOS
        rc, stdout, stderr = run_subprocess(["lsof", "-i", "-n", "-P"], timeout=30)
        if rc == 0 and stdout.strip():
            for line in stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 9:
                    continue
                name_field = " ".join(parts[8:])
                state = ""
                if "(" in name_field and name_field.endswith(")"):
                    addr_part, state_part = name_field.rsplit("(", 1)
                    state = state_part.rstrip(")")
                else:
                    addr_part = name_field
                local_addr, remote_addr = (
                    addr_part.split("->", 1) if "->" in addr_part else (addr_part, "")
                )
                connections.append(
                    {
                        "protocol": parts[7],
                        "local_address": local_addr.strip(),
                        "remote_address": remote_addr.strip(),
                        "state": state,
                        "pid": f"{parts[1]} ({parts[0]})",
                    }
                )
        else:
            audit.warning(f"macOS ağ bağlantıları alınamadı (lsof): {stderr.strip()}")

    audit.info(f"Ağ bağlantıları: {len(connections)} kayıt listelendi.")
    return connections


def collect_live_system_data(audit: AuditLogger) -> Dict[str, Any]:
    """Sistem bilgisi, çalışan süreçler ve ağ bağlantılarını tek seferde toplar."""
    return {
        "system_info": collect_system_info(audit),
        "processes": collect_processes(audit),
        "network_connections": collect_network_connections(audit),
    }
