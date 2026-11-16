"""Pinned isolated Linux labs; no environment override or arbitrary identity file."""
import os
from pathlib import Path
import socket

LABS={'agents-cloud-m0-01':'7d884427-4524-4109-a73b-fc847229a72d',
      'agents-cloud-m0-02':'cb9d447f-5fc1-4e42-9358-4db0d7925d83'}

def validate_identity(hostname,uuid,uid):
    if uid!=0 or hostname not in LABS or not isinstance(uuid,str) or uuid.strip().lower()!=LABS[hostname]:
        raise RuntimeError('Root and exact pinned isolated lab hostname/SMBIOS UUID required')
    return hostname

def require_lab():
    return validate_identity(socket.gethostname(),Path('/sys/class/dmi/id/product_uuid').read_text(),os.geteuid())
