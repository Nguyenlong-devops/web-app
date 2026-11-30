"""Validation for optional LAN and Wi-Fi hardware addresses."""
import re


def normalize_mac(value):
    if value is None or value == '':
        return ''
    if not isinstance(value, str):
        raise ValueError('Địa chỉ MAC phải có dạng AA:BB:CC:DD:EE:FF.')
    value = value.strip()
    if not value:
        return ''
    forms = (r'[0-9a-fA-F]{12}', r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',
             r'(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}', r'(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}')
    if not any(re.fullmatch(form, value) for form in forms):
        raise ValueError('Địa chỉ MAC không hợp lệ. Ví dụ: AA:BB:CC:DD:EE:FF.')
    compact = re.sub(r'[:.\-]', '', value).upper()
    return ':'.join(compact[i:i+2] for i in range(0,12,2))
