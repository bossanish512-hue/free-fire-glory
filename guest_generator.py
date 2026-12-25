# -*- coding: utf-8 -*-


import hmac
import hashlib
import requests
import string
import random
import json
import codecs
import time
from datetime import datetime, timezone
import os
import sys
import base64
import signal
import threading
import psutil
import re
import subprocess
import importlib
import logging
import warnings
import urllib3
import shutil
import inspect
import platform
import getpass
import asyncio
import ipaddress
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Optional, List, Any

import random as _rnd
_UA_POOL = [
    "GarenaMSDK/4.0.39(SM-A325M ;Android 13;en;HK;)",
    "GarenaMSDK/4.0.19P9(SM-M526B ;Android 13;pt;BR;)",
    "GarenaMSDK/4.0.30(Redmi Note 9 Pro ;Android 11;en;SG;)",
    "GarenaMSDK/4.0.25(ASUS_Z01QD ;Android 10;id;ID;)",
    "GarenaMSDK/4.0.35(SM-G998B ;Android 12;en;MY;)",
    "GarenaMSDK/4.0.22(OnePlus 9R ;Android 11;en;IN;)",
    "GarenaMSDK/4.0.40(Pixel 6 ;Android 13;en;US;)",
    "GarenaMSDK/4.0.18(Xiaomi Mi 11 ;Android 11;zh;TW;)",
    "GarenaMSDK/4.0.33(OPPO Reno6 ;Android 11;th;TH;)",
    "GarenaMSDK/4.0.28(vivo V23 ;Android 12;bn;BD;)",
    "GarenaMSDK/4.0.36(Samsung A72 ;Android 11;ur;PK;)",
    "GarenaMSDK/4.0.21(realme GT ;Android 12;vi;VN;)",
    "GarenaMSDK/4.0.44(Infinix Note 30 ;Android 13;ar;ME;)",
    "GarenaMSDK/4.0.17(Tecno Camon 19 ;Android 12;pt;BR;)",
    "GarenaMSDK/4.0.42(SM-A135F ;Android 12;en;PH;)",
    "GarenaMSDK/4.0.45(SM-A546B ;Android 14;en;SG;)",
    "GarenaMSDK/4.0.41(Redmi 12 ;Android 13;id;ID;)",
    "GarenaMSDK/4.0.37(POCO X5 Pro ;Android 13;en;MY;)",
    "GarenaMSDK/4.0.29(Samsung A53 ;Android 12;ar;ME;)",
    "GarenaMSDK/4.0.32(Narzo 50 ;Android 11;bn;BD;)",
]
def _rand_ua(): return _rnd.choice(_UA_POOL)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore")

class IPRotator:
    """Handles automatic dynamic IP spoofing per region (CIDR-based)."""

    REGION_IP_CIDRS = {
        "BD": [
            "27.147.128.0/17", "37.111.192.0/19", "59.152.96.0/20", "114.130.0.0/17"
        ],
        "IND": [
            "1.6.0.0/15", "1.38.0.0/15", "14.96.0.0/15", "27.4.0.0/14", "27.56.0.0/13"
        ],
        "ID": [
            "36.64.0.0/11", "101.255.0.0/16", "103.10.60.0/22", "114.120.0.0/13"
        ],
        "TH": [
            "1.46.0.0/15", "27.55.0.0/16", "49.228.0.0/15", "101.108.0.0/15"
        ],
        "VN": [
            "1.52.0.0/14", "14.160.0.0/11", "27.64.0.0/12", "113.160.0.0/12"
        ],
        "PK": [
            "39.32.0.0/11", "111.68.96.0/19", "182.176.0.0/12"
        ],
        "ME": [
            "94.200.0.0/14"
        ],
        "SG": [
            "103.6.148.0/22", "116.14.0.0/15", "118.200.0.0/15", "175.156.0.0/16"
        ],
        "BR": [
            "177.0.0.0/13", "186.192.0.0/12", "189.0.0.0/11", "200.96.0.0/12"
        ],
        "EU": [
            "2.16.0.0/12", "5.144.0.0/14", "31.40.0.0/14", "46.16.0.0/14"
        ],
        "CIS": [
            "95.165.0.0/16"
        ],
        "NA": [
            "24.0.0.0/12", "68.32.0.0/11", "73.0.0.0/10", "98.192.0.0/11"
        ],
        "SAC": [
            "181.0.0.0/12", "190.16.0.0/12", "200.40.0.0/14"
        ],
        "TW": [
            "1.160.0.0/12", "36.224.0.0/12", "118.160.0.0/12"
        ]
    }

    _cache = {}
    _cache_lock = threading.Lock()

    @classmethod
    def get_random_ip(cls, region):
        """Random IPv4 in the region's CIDR range, sampled with bounded integer math
        (no host expansion) so large blocks can't trigger MemoryError. Never raises."""
        region = (region or "").upper()
        with cls._cache_lock:
            nets = cls._cache.get(region)
            if nets is None:
                nets = []
                for cidr in cls.REGION_IP_CIDRS.get(region, []):
                    try:
                        nets.append(ipaddress.ip_network(cidr, strict=False))
                    except Exception:
                        continue
                cls._cache[region] = nets
        if not nets:
            # Unknown region: fall back to a random public-ish IPv4 (never raises).
            return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        net = random.choice(nets)
        net_int = int(net.network_address)
        bcast_int = int(net.broadcast_address)
        if bcast_int - net_int >= 2:  # usable host range -> skip network + broadcast
            addr = random.randint(net_int + 1, bcast_int - 1)
        else:
            addr = net_int
        try:
            return str(ipaddress.IPv4Address(addr))
        except Exception:
            return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


class SecurityShield:
    """Security checks removed"""
    @classmethod
    def verify_filename(cls): return True
    @classmethod
    def verify_credits(cls): return True, "OK"
    @classmethod
    def show_breach(cls, reason): pass


class VisualMaster:
    """Modern Termux-Responsive UI - Princess x AASHISH Edition"""

    COLORS = {
        'primary':   '\033[38;5;213m',   # Soft Pink
        'secondary': '\033[38;5;51m',    # Bright Cyan
        'success':   '\033[38;5;84m',    # Mint Green
        'error':     '\033[38;5;203m',   # Coral Red
        'warning':   '\033[38;5;221m',   # Warm Gold
        'rare':      '\033[38;5;220m',
        'couple':    '\033[38;5;219m',
        'info':      '\033[38;5;123m',
        'highlight': '\033[38;5;255m',
        'dim':       '\033[38;5;244m',
        'owner':     '\033[38;5;220m',
        'admin':     '\033[38;5;117m',
        'user':      '\033[38;5;84m',
        'border':    '\033[38;5;240m',
        'accent':    '\033[38;5;252m',
        'reset':     '\033[0m',
        'bold':      '\033[1m',
        'italic':    '\033[3m',
        'bg_dark':   '\033[48;5;235m',
        'box_red':   '\033[38;5;203m',
        'box_yellow':'\033[38;5;229m',
        'box_green': '\033[38;5;84m',
        'box_blue':  '\033[38;5;75m',
        'box_white': '\033[38;5;255m',
        'box_purple':'\033[38;5;141m',
        'c1':        '\033[38;5;213m',
        'c2':        '\033[38;5;51m',
        'c3':        '\033[38;5;84m',
        'c4':        '\033[38;5;220m',
        'c5':        '\033[38;5;219m',
        'c6':        '\033[38;5;123m',
    }

    ICONS = {
        'success': '', 'error': '', 'warning': '!',  'info': 'i',
        'rare': '[R]',    'couple': '[C]', 'fire': '*',    'rocket': '>',
        'lock': '#',    'key': 'K',   'shield': 'S',  'user': '@',
        'id': 'ID',      'pass': 'P',  'time': 'T',    'speed': '^',
        'target': '>',  'folder': 'D','stats': '=',   'globe': 'G',
        'thread': '|',  'crown': '*', 'star': '*',    'heart': 'H',
        'admin': '*',   'owner': '*', 'user_icon': '@','edit': 'E',
        'save': 'S',    'config': 'C','custom': 'M',  'credit': 'A',
        'sword': 'X',  'diamond': 'D',
    }

    BOX = {
        'tl': '╭', 'tr': '╮', 'bl': '╰', 'br': '╯', 'h': '─', 'v': '│',
        'ml': '├', 'mr': '┤',
    }

    @classmethod
    def _term_width(cls, max_w=68):
        cols = shutil.get_terminal_size((56, 24)).columns
        return min(max_w, max(38, cols - 2))

    @staticmethod
    def _strip_ansi(text):
        return re.sub(r'\033\[[0-9;]*m', '', str(text))

    @classmethod
    def center_text(cls, text, width=None):
        if width is None:
            width = cls._term_width()
        vis = cls._strip_ansi(text)
        if len(vis) >= width:
            return text
        left = (width - len(vis)) // 2
        right = width - len(vis) - left
        return (' ' * left) + text + (' ' * right)

    @classmethod
    def create_box(cls, title=None, width=None, height=1):
        w = cls._term_width() if width is None else min(width, cls._term_width(width))
        lines = []
        C = cls.COLORS
        if title:
            t_vis = cls._strip_ansi(title)
            rem = max(0, w - len(t_vis) - 5)
            top = f"{C['border']}{cls.BOX['tl']}{cls.BOX['h']} {C['primary']}{C['bold']}{title}{C['reset']}{C['border']} {cls.BOX['h'] * rem}{cls.BOX['tr']}{C['reset']}"
        else:
            top = f"{C['border']}{cls.BOX['tl']}{cls.BOX['h'] * (w - 2)}{cls.BOX['tr']}{C['reset']}"
        lines.append(top)
        for _ in range(max(0, height - 1)):
            lines.append(f"{C['border']}{cls.BOX['v']}{' ' * (w - 2)}{cls.BOX['v']}{C['reset']}")
        lines.append(f"{C['border']}{cls.BOX['bl']}{cls.BOX['h'] * (w - 2)}{cls.BOX['br']}{C['reset']}")
        return lines

    @classmethod
    def create_panel(cls, title, content, width=None, color='primary'):
        w = cls._term_width() if width is None else min(width, cls._term_width(width))
        inner = w - 4
        C = cls.COLORS
        t_clean = title.strip()
        if len(t_clean) > w - 6:
            t_clean = t_clean[:max(1, w - 8)] + ".."
        rem = max(0, w - len(t_clean) - 5)
        result = [
            f"{C['border']}{cls.BOX['tl']}{cls.BOX['h']} {C[color]}{C['bold']}{t_clean}{C['reset']}{C['border']} {cls.BOX['h'] * rem}{cls.BOX['tr']}{C['reset']}"
        ]
        for raw_line in str(content).split('\n'):
            vis = cls._strip_ansi(raw_line)
            if len(vis) <= inner:
                pad = inner - len(vis)
                result.append(f"{C['border']}{cls.BOX['v']}{C['reset']} {C['accent']}{raw_line}{C['reset']}{' ' * pad} {C['border']}{cls.BOX['v']}{C['reset']}")
            else:
                # Word-wrap plain lines cleanly so borders never break on Termux
                plain = vis
                while plain:
                    chunk = plain[:inner]
                    plain = plain[inner:]
                    pad = inner - len(chunk)
                    result.append(f"{C['border']}{cls.BOX['v']}{C['reset']} {C['accent']}{chunk}{C['reset']}{' ' * pad} {C['border']}{cls.BOX['v']}{C['reset']}")
        result.append(f"{C['border']}{cls.BOX['bl']}{cls.BOX['h'] * (w - 2)}{cls.BOX['br']}{C['reset']}")
        return '\n'.join(result)

    @classmethod
    def create_progress_bar(cls, current, total, width=32):
        C = cls.COLORS
        percent = current / total if total > 0 else 0
        filled = int(width * percent)
        bar = f"{C['primary']}{'█' * filled}{C['dim']}{'░' * (width - filled)}{C['reset']}"
        return f"{bar} {C['bold']}{C['warning']}{percent*100:5.1f}%{C['reset']}"

    @classmethod
    def clear(cls):
        os.system('cls' if os.name == 'nt' else 'clear')

    _header_shown = False

    @classmethod
    def show_header(cls, user_level="USER"):
        cls.clear()
        if not cls._header_shown:
            cls.animate_header(user_level)
            cls._header_shown = True
        else:
            cls.render_compact_header(user_level)

    @classmethod
    def render_compact_header(cls, user_level="USER"):
        w = cls._term_width()
        inner = w - 4
        C = cls.COLORS
        R = C['reset']; B = C['bold']
        lv_col = C['owner'] if user_level == "OWNER" else (C['admin'] if user_level == "ADMIN" else C['user'])
        line1 = cls.center_text(f"{C['c1']}{B}AASHISH GUEST GENERATOR{R}", inner)
        line2 = cls.center_text(f"{C['c2']}{Config.RELEASE_VERSION} ({Config.CLIENT_VERSION}){R} {C['dim']}|{R} {lv_col}{B}{user_level}{R}", inner)
        line3 = cls.center_text(f"{C['dim']}Made with love by Princess for AASHISH{R}", inner)
        print(f"{C['border']}╭{'─' * (w - 2)}╮{R}")
        print(f"{C['border']}│{R} {line1} {C['border']}│{R}")
        print(f"{C['border']}│{R} {line2} {C['border']}│{R}")
        print(f"{C['border']}│{R} {line3} {C['border']}│{R}")
        print(f"{C['border']}╰{'─' * (w - 2)}╯{R}")

    @classmethod
    def animate_header(cls, user_level="USER"):
        """Sleek Termux-first launch header"""
        C = cls.COLORS
        R = C['reset']; B = C['bold']
        cls.render_compact_header(user_level)
        w = cls._term_width()
        bar_w = max(16, min(36, w - 20))
        for i in range(bar_w + 1):
            filled = "█" * i
            empty  = "░" * (bar_w - i)
            pct    = int(i / bar_w * 100)
            sys.stdout.write(f"\r {C['c2']}Starting {C['c1']}{B}{filled}{C['dim']}{empty}{R} {C['c4']}{pct:3d}%{R}")
            sys.stdout.flush()
            time.sleep(0.01)
        print(f"\r {' ' * (w - 2)}\r {C['success']}{B}● READY{R} {C['dim']}• All systems online{R}\n")


VISUAL = VisualMaster()


USER_LEVEL = "OWNER"


def install_requirements():
    required = ['requests', 'pycryptodome', 'colorama', 'psutil', 'protobuf']
    for pkg in required:
        try:
            if pkg == 'pycryptodome':
                import Crypto
            elif pkg == 'requests':
                import requests
            elif pkg == 'colorama':
                from colorama import Fore, Style, init
            elif pkg == 'psutil':
                import psutil
            elif pkg == 'protobuf':
                import google.protobuf
        except ImportError:
            print(f"{VISUAL.COLORS['info']} Installing {pkg}...{VISUAL.COLORS['reset']}")
            try:
                process = subprocess.Popen(
                    [sys.executable, '-m', 'pip', 'install', '--no-cache-dir', pkg, '-q'],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE
                )
                try:
                    stdout, stderr = process.communicate(timeout=30)
                    if process.returncode == 0:
                        print(f"{VISUAL.COLORS['success']} {pkg} installed{VISUAL.COLORS['reset']}")
                except subprocess.TimeoutExpired:
                    process.kill()
            except Exception:
                pass
    try:
        from colorama import Fore, Style, init
        init(autoreset=True)
    except:
        pass

# install_requirements()  # disabled: dependencies are already installed

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad
    AES_AVAILABLE = True
except:
    AES_AVAILABLE = False
    def aes_encrypt(data): return data.encode() if isinstance(data, str) else data

def _load_isolated_pb2(module_name, message_names):
    """Load the supplied generated pb2 descriptors in a private descriptor pool.

    app.py registers thunderFF.proto (which also defines MajorLoginRes) in the
    default pool, so loading these files normally would clash in either import order.
    """
    import ast as _ast
    import sys as _sys
    import types as _types
    from google.protobuf import descriptor_pb2 as _desc_pb2
    from google.protobuf import descriptor_pool as _desc_pool
    from google.protobuf import message_factory as _msg_factory

    _dir = os.path.dirname(os.path.abspath(__file__))
    _path = os.path.join(_dir, module_name + ".py")
    with open(_path, "r", encoding="utf-8") as _f:
        _m = re.search(r"AddSerializedFile\((b'.*?')\)", _f.read(), re.S)
    if not _m:
        raise ImportError(module_name)
    _fd = _desc_pb2.FileDescriptorProto()
    _fd.ParseFromString(_ast.literal_eval(_m.group(1)))
    _pool = _desc_pool.DescriptorPool()
    _pool.Add(_fd)
    _mod = _types.ModuleType(module_name)
    for _name in message_names:
        setattr(_mod, _name, _msg_factory.GetMessageClass(_pool.FindMessageTypeByName(_name)))
    _sys.modules[module_name] = _mod
    return _mod


try:
    MajoRLoGinrEs_pb2 = _load_isolated_pb2("MajoRLoGinrEs_pb2", ["MajorLoginRes"])
    PorTs_pb2 = _load_isolated_pb2("PorTs_pb2", ["GetLoginData"])
    my_pb2 = _load_isolated_pb2("my_pb2", ["GameData"])
    output_pb2 = _load_isolated_pb2("output_pb2", ["Garena_420"])
    NEW_PROTO_AVAILABLE = True
except Exception:
    NEW_PROTO_AVAILABLE = False


class Config:
    VERSION = "12.0 ULTIMATE ADMIN CONTROL"
    CPU_CORES = max(1, psutil.cpu_count() or 4)
    MAX_THREAD_CEILING = 4096
    MAX_THREADS = min(MAX_THREAD_CEILING, max(512, CPU_CORES * 64))
    THREAD_STACK_SIZE = 2 * 1024 * 1024
    USER_LEVEL = USER_LEVEL
    IP_ROTATION_ENABLED = True

    SUCCESS = 0; RARE = 0; COUPLES = 0; ACTIVATED = 0; FAILED = 0; BIO = 0; ATTEMPTS = 0
    LOCK = threading.Lock()
    FILE_LOCKS = {}

    EXIT = False
    AUTO_ACT = True
    SAFE_NO_GL_MODE = False  # False = Always run GetLoginData + TCP so account initializes & shows up in-game
    AUTO_BIO = False
    BIO_CHANCE = 1.0
    AUTO_EQUIP_HOMER = False
    AUTO_EQUIP_EMOTE = False
    AVATAR_CHOICE    = "HOMER"  # HOMER, MAXIM, SHIROU, RANDOM
    RANDOM_NAME_MODE = False
    MAX_RETRIES = 8
    ACTIVATION_RETRIES = 3   # synchronous re-activation attempts before an account is discarded

    CUSTOM_NAME_PREFIX = "AASHISH"
    CUSTOM_PASS_PREFIX = ""
    ADMIN_PANEL_PASSWORD = "aashish"
    CUSTOM_RARITY_THRESHOLD = 3
    CUSTOM_TARGET = 999999999
    CURRENT_JSON_BASE = "accounts"
    CURRENT_ACTIVATED_BASE = "accounts-activated"

    if USER_LEVEL in ["ADMIN", "OWNER"]:
        DEBUG_MODE = True
        VERBOSE_LOGGING = True
        MAX_THREADS = min(MAX_THREAD_CEILING, max(1024, CPU_CORES * 128))
        CAN_EDIT_CREDITS = True
    else:
        DEBUG_MODE = False
        VERBOSE_LOGGING = False
        CAN_EDIT_CREDITS = False

    if USER_LEVEL == "OWNER":
        BYPASS_RATE_LIMIT = True
        FORCE_GENERATION = True
        CUSTOM_API_PRIORITY = True
    else:
        BYPASS_RATE_LIMIT = False
        FORCE_GENERATION = False
        CUSTOM_API_PRIORITY = False

    RARITY_THRESHOLD = 3

    BIO_TEXT = "[FF69B4]Made with love by Princess for AASHISH"

    REGION_LANG = {
        "ME": "ar", "IND": "hi", "ID": "id", "VN": "vi", "TH": "th",
        "BD": "bn", "PK": "ur", "SG": "en", "TW": "zh", "CIS": "ru",
        "EU": "en", "NA": "en", "SAC": "es", "BR": "pt"
    }

    ACTIVATION_REGIONS = {
        'IND': {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.freefireind.in/GetLoginData',
                'client_host': 'clientbp.freefireind.in'},
        'BD':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'PK':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'ID':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'TH':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'VN':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'ME':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'SG':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'BR':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://client.us.freefiremobile.com/GetLoginData',
                'client_host': 'client.us.freefiremobile.com'},
        'NA':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://client.us.freefiremobile.com/GetLoginData',
                'client_host': 'client.us.freefiremobile.com'},
        'SAC': {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://client.us.freefiremobile.com/GetLoginData',
                'client_host': 'client.us.freefiremobile.com'},
        'EU':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'CIS': {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
        'TW':  {'guest_url': 'https://100067.connect.garena.com/oauth/guest/token/grant',
                'major_login_url': 'https://loginbp.ppmainecoonghj.com/MajorLogin',
                'get_login_data_url': 'https://clientbp.ppmainecoonghj.com/GetLoginData',
                'client_host': 'clientbp.ppmainecoonghj.com'},
    }

    HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    API_KEY  = bytes.fromhex(HEX_KEY)

    REGISTER_URL       = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
    REGISTER_URL_ALT   = "https://ffmconnect.live.gop.garenanow.com/api/v2/oauth/guest:register"
    REGISTER_URL_ALT2  = "https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest:register"
    TOKEN_URL          = "https://100067.connect.garena.com/oauth/guest/token/grant"
    TOKEN_URL_V2       = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    TOKEN_URL_V2_ALT   = "https://ffmconnect.live.gop.garenanow.com/api/v2/oauth/guest/token:grant"
    TOKEN_URL_V2_ALT2  = "https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest/token:grant"
    LOGIN_HOST         = "loginbp.ppmainecoonghj.com"
    MAJOR_REGISTER_URL = "https://loginbp.ppmainecoonghj.com/MajorRegister"
    MAJOR_LOGIN_URL    = "https://loginbp.ppmainecoonghj.com/MajorLogin"
    CHOOSE_REGION_URL  = "https://loginbp.ppmainecoonghj.com/ChooseRegion"
    CHOOSE_NEWBIE_URL  = "https://loginbp.ppmainecoonghj.com/ChooseNewbieChoice"
    CLIENT_VERSION     = "1.135.3"
    RELEASE_VERSION    = "OB56"

    CURRENT_DIR            = os.path.dirname(os.path.abspath(__file__))
    BASE_FOLDER            = os.path.join(CURRENT_DIR, "AASHISH")
    TOKENS_FOLDER          = os.path.join(BASE_FOLDER, "TOKENS")
    ACCOUNTS_FOLDER        = os.path.join(BASE_FOLDER, "ACCOUNTS")
    RARE_ACCOUNTS_FOLDER   = os.path.join(BASE_FOLDER, "RARE_ACCOUNTS")
    COUPLES_ACCOUNTS_FOLDER= os.path.join(BASE_FOLDER, "COUPLES_ACCOUNTS")
    GHOST_FOLDER           = os.path.join(BASE_FOLDER, "GHOST")
    GHOST_ACCOUNTS_FOLDER  = os.path.join(GHOST_FOLDER, "ACCOUNTS")
    GHOST_RARE_FOLDER      = os.path.join(GHOST_FOLDER, "RARE_ACCOUNTS")
    GHOST_COUPLES_FOLDER   = os.path.join(GHOST_FOLDER, "COUPLES_ACCOUNTS")
    ACTIVATED_FOLDER       = os.path.join(BASE_FOLDER, "ACTIVATED")
    FAILED_ACTIVATION_FOLDER = os.path.join(BASE_FOLDER, "FAILED_ACTIVATION")
    CONFIG_FOLDER          = os.path.join(BASE_FOLDER, "CONFIG")
    BACKUP_FOLDER          = os.path.join(BASE_FOLDER, "BACKUP")

    @classmethod
    def create_folders(cls):
        folders = [
            cls.BASE_FOLDER, cls.TOKENS_FOLDER, cls.ACCOUNTS_FOLDER,
            cls.RARE_ACCOUNTS_FOLDER, cls.COUPLES_ACCOUNTS_FOLDER,
            cls.GHOST_FOLDER, cls.GHOST_ACCOUNTS_FOLDER, cls.GHOST_RARE_FOLDER,
            cls.GHOST_COUPLES_FOLDER, cls.ACTIVATED_FOLDER,
            cls.FAILED_ACTIVATION_FOLDER, cls.CONFIG_FOLDER, cls.BACKUP_FOLDER
        ]
        print(f"{VISUAL.COLORS['info']} Creating folders...{VISUAL.COLORS['reset']}")
        for folder in folders:
            os.makedirs(folder, exist_ok=True)
        print(f"{VISUAL.COLORS['success']} Folders ready!{VISUAL.COLORS['reset']}")


FF_NAME_MAX = 11

_EXPONENT_MAP = {str(d): c for d, c in zip("0123456789", "⁰¹²³⁴⁵⁶⁷⁸⁹")}

FIELD_22 = bytes.fromhex(
    "474752450101010074020000a1c032da9739fca9d42675b36ae2d8bb1eb62363db9e9aacf5e31b69bba429f196af2a8d"
    "07fc613241718f7b614109fa3ad737f74ed07d8102719606abe4a08b9535b4edebc820f32a71b5ec6c13691b95ff26dc"
    "3fc04c7b56961743ba398580cc82fe653005f417a05814f4d9a724a4b0c88954c141c765de7ee4833cf72db56cb65b04"
    "1440fbc85cb901eb6a8c391989645e18233d40eb488411d71cda9af027b9746d05a8d4eafa737db9dd4a876eee8ccb5a"
    "7d76ae9ac3c786a2e601bc0ebd50696a34b3b0e0e6ba74b4608cd73b3a513acda9eddc05d23dad74b4840d99e1c7abb7"
    "d880c1519806124ba63aeda42a5658e45b7311d5a7d0e1d1e17c95bb83c9f23c6d5ffa32ef2aa1314084727fff95704f"
    "5194e2f79cd02c5dd5407a31fade65f53246d7f1f2672ebad8ecbd5cef2f55358f20307b80642f2b694bb34bb51a3eeb"
    "f615f9e0dc8157f15adea4fb1187daeaf11141c5f4299bdfebf5da802ffcaa2d2c1dcda0ecba2af2fb95a03a93a60189"
    "508f1d55a3e8759fc12f1589a40be776f941250127a3a4c50cfb3c5272201181c615a479ff73b269f4d0ad427ec9579fe"
    "c714ce46821db1285f3aa6c4ac08c18d209dd1db665c497f24926fb63ffc299236bc12b8b0a8eec7b02fa1bd2a0d163b"
    "52520706a96aeda5b715144ad6f43760ac1b8e64d5513c4eb0a7beb8f1fc45acc92a8f7cee77fee3e3411a94fb81921a"
    "b347a61284d2031899677a0efe11a4fa40a46e53ff3d9e1e333de215eeaab16d8f16885c45f1a11cf28d4fe3d08f58d3"
    "4a0a326bb9bc4374fc5ebf3f8df781630b04d106791397c26a37f891aeb1722b72c3c21789f0753d63d508b2705d62a4b"
    "5671aefae8e902c041dea04bdbf71523a85bbbb3798e162133017d4751665cd1f6f3959dd5d48d7873541b8c0ade5731"
    "e94b8177f6b089"
)

_GARENA_COOLDOWN_UNTIL = 0.0
_GARENA_COOLDOWN_LOCK  = threading.Lock()
_REG_GAP_LOCK = threading.Lock()
_LAST_REG_AT = 0.0
_REG_MIN_GAP = 0.8

def _check_garena_cooldown():
    with _GARENA_COOLDOWN_LOCK:
        now = time.time()
        wait_s = _GARENA_COOLDOWN_UNTIL - now if now < _GARENA_COOLDOWN_UNTIL else 0.0
    if wait_s > 0:
        time.sleep(min(wait_s + 0.2, 12.0))

def _trigger_garena_cooldown(seconds=6.0):
    global _GARENA_COOLDOWN_UNTIL
    with _GARENA_COOLDOWN_LOCK:
        _GARENA_COOLDOWN_UNTIL = max(_GARENA_COOLDOWN_UNTIL, time.time() + seconds)

def _read_varint_buf(buf, off):
    val = 0
    shift = 0
    n = len(buf)
    while off < n:
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, off
        shift += 7
        if shift > 63:
            break
    return val, off

def _find_proto_start(buf):
    if not buf:
        return 0
    if buf[0] == 0x0a:
        return 0
    if len(buf) > 64 and buf[64] in (0x08, 0x0a, 0x10, 0x12):
        return 64
    for off in range(0, min(256, max(1, len(buf) - 6))):
        if buf[off] != 0x08:
            continue
        val, _ = _read_varint_buf(buf, off + 1)
        if 100_000_000 <= val <= 99_999_999_999:
            return off
    return 64 if len(buf) > 64 else 0

def _parse_proto_fields(buf):
    fields = {}
    pos = 0
    n = len(buf)
    while pos < n:
        try:
            key, pos = _read_varint_buf(buf, pos)
            fn, wt = key >> 3, key & 0x07
            if fn == 0:
                break
            if wt == 0:
                val, pos = _read_varint_buf(buf, pos)
            elif wt == 2:
                ln, pos = _read_varint_buf(buf, pos)
                if ln < 0 or pos + ln > n:
                    break
                val = buf[pos:pos + ln]
                pos += ln
            elif wt == 5:
                if pos + 4 > n:
                    break
                val = buf[pos:pos + 4]
                pos += 4
            elif wt == 1:
                if pos + 8 > n:
                    break
                val = buf[pos:pos + 8]
                pos += 8
            else:
                break
            fields.setdefault(fn, []).append(val)
        except Exception:
            break
    return fields

def _extract_first_varint(buf, target_fn):
    parsed = _parse_proto_fields(buf)
    vals = parsed.get(target_fn)
    if vals and isinstance(vals[0], int):
        return vals[0]
    return None

def _extract_major_login_data(raw):
    """Extract JWT, account_id, client URL, AES key/iv, and timestamp from MajorLogin response."""
    res = {"account_id": "N/A", "jwt_token": "", "ml_key": None, "ml_iv": None,
           "ml_timestamp": None, "ml_url": None, "region": None}
    if not raw or len(raw) < 10:
        return res

    # Try protobuf starting after 64-byte header (and fallback at offset 0)
    offsets = []
    start = _find_proto_start(raw)
    if start not in offsets:
        offsets.append(start)
    if 64 not in offsets and len(raw) > 64:
        offsets.append(64)
    if 0 not in offsets:
        offsets.append(0)

    for off in offsets:
        body = raw[off:]
        fields = _parse_proto_fields(body)
        if not fields:
            continue
        jwt_b = fields.get(8, [None])[0]
        if isinstance(jwt_b, bytes) and jwt_b.startswith(b"eyJ"):
            res["jwt_token"] = jwt_b.decode("utf-8", errors="ignore")
            url_b = fields.get(10, [None])[0]
            if isinstance(url_b, bytes) and url_b:
                u = url_b.decode("utf-8", errors="ignore").strip()
                if u and not u.startswith(("http://", "https://")):
                    u = "https://" + u
                res["ml_url"] = u
            key_b = fields.get(22, [None])[0]
            iv_b  = fields.get(23, [None])[0]
            if not isinstance(key_b, bytes) or len(key_b) != 16:
                sixteens = [v for vals in fields.values() for v in vals if isinstance(v, bytes) and len(v) == 16]
                if len(sixteens) >= 2:
                    key_b, iv_b = sixteens[0], sixteens[1]
            if isinstance(key_b, bytes) and len(key_b) == 16:
                res["ml_key"] = key_b
            if isinstance(iv_b, bytes) and len(iv_b) == 16:
                res["ml_iv"] = iv_b

            aid_v = fields.get(1, [None])[0]
            if isinstance(aid_v, int) and aid_v > 1000:
                res["account_id"] = str(aid_v)

            for fn in (2, 3, 4, 5):
                tv = fields.get(fn, [None])[0]
                if isinstance(tv, int) and 10**9 <= tv <= 10**10:
                    res["ml_timestamp"] = str(tv)
                    break
            if not res["ml_timestamp"]:
                for vals in fields.values():
                    for v in vals:
                        if isinstance(v, int) and 10**9 <= v <= 10**10:
                            res["ml_timestamp"] = str(v)
                            break
                    if res["ml_timestamp"]:
                        break
            if not res["ml_timestamp"]:
                res["ml_timestamp"] = str(int(time.time()))
            break

    if not res["jwt_token"] and NEW_PROTO_AVAILABLE:
        for off in offsets:
            try:
                ml_msg = MajoRLoGinrEs_pb2.MajorLoginRes()
                ml_msg.ParseFromString(raw[off:])
                if ml_msg.token and ml_msg.token.startswith("eyJ"):
                    res["jwt_token"] = ml_msg.token
                    res["ml_key"] = bytes(ml_msg.key) if ml_msg.key else None
                    res["ml_iv"] = bytes(ml_msg.iv) if ml_msg.iv else None
                    res["ml_timestamp"] = str(ml_msg.timestamp) if ml_msg.timestamp else str(int(time.time()))
                    if ml_msg.url:
                        u = ml_msg.url.strip()
                        res["ml_url"] = u if u.startswith(("http://", "https://")) else "https://" + u
                    if ml_msg.account_uid:
                        res["account_id"] = str(ml_msg.account_uid)
                    break
            except Exception:
                pass

    if not res["jwt_token"]:
        try:
            text = raw.decode("latin-1", errors="ignore")
            start_i = text.find("eyJ")
            if start_i != -1:
                seg = text[start_i:]
                d1 = seg.find(".")
                d2 = seg.find(".", d1 + 1) if d1 != -1 else -1
                if d2 != -1:
                    tb = seg[:d2 + 44]
                    b64c = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
                    while tb and tb[-1] not in b64c:
                        tb = tb[:-1]
                    res["jwt_token"] = tb
        except Exception:
            pass

    if res["jwt_token"] and res["account_id"] == "N/A":
        res["account_id"] = decode_jwt_token(res["jwt_token"])
    return res

def generate_exponent_number(digits: int = 2) -> str:
    """Return a superscript number with exactly `digits` length (1–3 typical)."""
    digits = max(1, min(5, int(digits)))
    lo = 1 if digits == 1 else 10 ** (digits - 1)
    hi = (10 ** digits) - 1
    number = random.randint(lo, hi)
    return "".join(_EXPONENT_MAP[d] for d in f"{number:0{digits}d}")

_WRAPPING_PAIRS = [
    ('\ua9c1', '\ua9c2'),
    ('\u300e', '\u300f'),
    ('\u3010', '\u3011'),
    ('\u300a', '\u300b'),
    ('\u3008', '\u3009'),
    ('\u3014', '\u3015'),
    ('\u3016', '\u3017'),
    ('\u3018', '\u3019'),
    ('\u301a', '\u301b'),
    ('\u276c', '\u276d'),
    ('\u276e', '\u276f'),
    ('\u2985', '\u2986'),
    ('\u27e6', '\u27e7'),
    ('\u27e8', '\u27e9'),
    ('\u2af7', '\u2af8'),
]

_SINGLE_SYMBOLS = [
    '\u2606', '\u2605', '\u2727', '\u2726', '\u2729', '\u272a', '\u272b', '\u272c',
    '\u272d', '\u272e', '\u272f', '\u2730', '\u2661', '\u2665', '\u2764', '\u2765',
    '\u2766', '\u2767', '\u309d', '\u3005', '\u3006', '\u2042', '\u203b', '\u2051',
    '\u2020', '\u2021', '\u2022', '\u2023', '\u2740', '\u2741', '\u2743', '\u2744',
    '\u2745', '\u2746', '\u2747', '\u2748', '\u2749', '\u274a', '\u274b', '\u2192',
    '\u2190', '\u2191', '\u2193', '\u2194', '\u2195', '\u2794', '\u2799', '\u279b',
    '\u279c', '\u279d', '\u279e', '\u279f', '\u27a0', '\u27a1', '\u303d', '\u3030',
    '\u301c', '\uff5e', '\u2248', '\u221e', '\u266a', '\u266b', '\u266c', '\u2669',
    '▲', 'ℳ', '°', 'ℛ', 'ツ', '◇', '༺', '◆', '웃', '彡', 'ン', '乂', '༄', '유',
    'ヅ', 'Ø', '♪', 'シ', '⊹', '.', '', '', '◈', '►', '༻', 'ッ', 'ジ', '⋆', '⋈',
]

_RANDOM_NAME_WORDS = [
    "Shadow", "Vortex", "Blaze", "Ghost", "Nova", "Storm", "Venom", "Cyber",
    "Alpha", "Omega", "Apex", "Titan", "Kira", "Zeno", "Ryu", "Sora",
    "Phoenix", "Knight", "Viper", "Reaper", "Hunter", "Slayer", "King", "Demon",
]

def generate_api_nickname(session, open_id, lang="en", host="loginbp.ppmainecoonghj.com"):
    """Fetch a clean random nickname from Garena's GenerateNickname endpoint."""
    try:
        plain = run_async(CrEaTe_ProTo({1: lang, 2: open_id}))
        enc = E_AEs(bytes(plain).hex())
        headers = {
            "Accept-Encoding": "gzip",
            "Authorization": "Bearer",
            "Connection": "Keep-Alive",
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": host,
            "ReleaseVersion": Config.RELEASE_VERSION,
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": "2018.4.12f1",
        }
        resp = session.post(f"https://{host}/GenerateNickname", data=enc, headers=headers, verify=False, timeout=8)
        if resp.status_code == 200 and resp.text.strip():
            nick = resp.text.strip()
            if 2 <= len(nick) <= FF_NAME_MAX:
                return nick
    except Exception:
        pass
    return None

def generate_random_name(force_alnum=False, random_mode=None):
    """Styled nickname that NEVER exceeds Free Fire's 11-char limit."""
    use_random = Config.RANDOM_NAME_MODE if random_mode is None else random_mode
    if use_random:
        word = random.choice(_RANDOM_NAME_WORDS)
        alnum = ''.join(random.choices(string.ascii_uppercase + string.digits, k=4))
        return (word[:max(1, FF_NAME_MAX - 4)] + alnum)[:FF_NAME_MAX]

    base = (Config.CUSTOM_NAME_PREFIX or "AASHISH").strip() or "AASHISH"
    base = base[:FF_NAME_MAX]
    room = FF_NAME_MAX - len(base)
    if room <= 0:
        if force_alnum:
            alnum = ''.join(random.choices(string.ascii_uppercase + string.digits, k=4))
            return (base[:max(1, FF_NAME_MAX - 4)] + alnum)[:FF_NAME_MAX]
        return base

    if force_alnum:
        k = min(4, max(2, room))
        alnum = ''.join(random.choices(string.ascii_uppercase + string.digits, k=k))
        return (base[:FF_NAME_MAX - k] + alnum)[:FF_NAME_MAX]

    open_b = close_b = ""
    if room >= 3 and random.random() < 0.40:
        open_b, close_b = random.choice(_WRAPPING_PAIRS)
        room -= 2

    exp_digits = 0
    if room >= 1 and random.random() < 0.70:
        exp_digits = random.randint(1, min(3, room))

    sym_count = room - exp_digits
    suffix = [random.choice(_SINGLE_SYMBOLS) for _ in range(sym_count)]
    if exp_digits:
        suffix.append(generate_exponent_number(exp_digits))

    name = f"{open_b}{base}{close_b}{''.join(suffix)}"
    return name[:FF_NAME_MAX]

def generate_custom_password():
    prefix = (Config.CUSTOM_PASS_PREFIX or "").strip()
    if not prefix:
        prefix = ''.join(random.choice(string.ascii_uppercase) for _ in range(4))
    suffix = ''.join(random.choice('0123456789ABCDEF') for _ in range(16))
    return f"{prefix}{suffix}"

def smart_delay():
    pass

def encode_string(original):
    keystream = [0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,
                 0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30]
    encoded = ""
    for i in range(len(original)):
        encoded += chr(ord(original[i]) ^ keystream[i % len(keystream)])
    return {"open_id": original, "field_14": encoded}

def to_unicode_escaped(s):
    return ''.join(c if 32 <= ord(c) <= 126 else '\\u{:04x}'.format(ord(c)) for c in s)

def decode_jwt_token(jwt_token):
    try:
        parts = jwt_token.split('.')
        if len(parts) >= 2:
            payload_part = parts[1]
            padding = 4 - len(payload_part) % 4
            if padding != 4:
                payload_part += '=' * padding
            decoded = base64.urlsafe_b64decode(payload_part)
            data = json.loads(decoded)
            account_id = data.get('account_id') or data.get('external_id')
            if account_id:
                return str(account_id)
    except:
        pass
    return "N/A"


async def EnC_Vr(N):
    if N < 0: return b''
    H = []
    while True:
        BesTo = N & 0x7F
        N >>= 7
        if N: BesTo |= 0x80
        H.append(BesTo)
        if not N: break
    return bytes(H)

async def CrEaTe_VarianT(field_number, value):
    return await EnC_Vr((field_number << 3) | 0) + await EnC_Vr(value)

async def CrEaTe_LenGTh(field_number, value):
    h = await EnC_Vr((field_number << 3) | 2)
    e = value.encode() if isinstance(value, str) else value
    return h + await EnC_Vr(len(e)) + e

async def CrEaTe_ProTo(fields):
    p = bytearray()
    for f, v in fields.items():
        if isinstance(v, dict):
            p.extend(await CrEaTe_LenGTh(f, await CrEaTe_ProTo(v)))
        elif isinstance(v, int):
            p.extend(await CrEaTe_VarianT(f, v))
        elif isinstance(v, (str, bytes)):
            p.extend(await CrEaTe_LenGTh(f, v))
    return p

def run_async(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()

def E_AEs(Pc):
    if not AES_AVAILABLE:
        return bytes.fromhex(Pc)
    Z = bytes.fromhex(Pc)
    key = b'4>!?DMF*4U+:T$.4'
    iv  = b'tru1*eN!tIC.b}j~'
    K = AES.new(key, AES.MODE_CBC, iv)
    return K.encrypt(pad(Z, AES.block_size))

def encrypt_api(plain_text):
    if not AES_AVAILABLE:
        return plain_text
    Z = bytes.fromhex(plain_text)
    key = b'4>!?DMF*4U+:T$.4'
    iv  = b'tru1*eN!tIC.b}j~'
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(Z, AES.block_size)).hex()


class APIMaster:
    HEX_KEY  = Config.HEX_KEY
    API_KEY  = Config.API_KEY
    API_POOL = [{"id": "100067", "key": Config.API_KEY, "label": f"API {i:02d} "} for i in range(1, 8)]

    @classmethod
    def init(cls):
        more_ids = ["100068","100069","100070","100071","100072"]
        for i, api_id in enumerate(more_ids, start=len(cls.API_POOL)+1):
            cls.API_POOL.append({"id": api_id, "key": cls.API_KEY, "label": f"API {i:02d} "})
        return len(cls.API_POOL)

API_COUNT = APIMaster.init()


class CreditEditor:
    CREDIT_FILE = os.path.join(Config.CONFIG_FOLDER, "credit_config.json")

    @classmethod
    def load_credits(cls):
        default_credits = {
            "primary_credit": "Made with love by Princess for AASHISH",
            "github": "https://github.com/AASHISH",
            "telegram1": "@AASHISH",
            "telegram2": "@nexcloud_in",
            "display_name": "AASHISH",
            "banner_text": " POWERED BY AASHISH ",
            "footer_text": " Made with love by Princess for AASHISH",
            "bio_text": "[FF69B4]Made with love by Princess for AASHISH",
            "last_modified": datetime.now().isoformat(),
            "modified_by": Config.USER_LEVEL
        }
        try:
            if os.path.exists(cls.CREDIT_FILE):
                with open(cls.CREDIT_FILE, 'r') as f:
                    return json.load(f)
            else:
                cls.save_credits(default_credits)
                return default_credits
        except:
            return default_credits

    @classmethod
    def save_credits(cls, credits):
        try:
            credits["last_modified"] = datetime.now().isoformat()
            credits["modified_by"] = Config.USER_LEVEL
            os.makedirs(os.path.dirname(cls.CREDIT_FILE), exist_ok=True)
            with open(cls.CREDIT_FILE, 'w') as f:
                json.dump(credits, f, indent=4)
            return True
        except:
            return False

    @classmethod
    def backup_current_file(cls):
        try:
            backup_name = f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.py"
            backup_path = os.path.join(Config.BACKUP_FOLDER, backup_name)
            shutil.copy2(__file__, backup_path)
            return backup_path
        except:
            return None


_FILE_LOCKS_MASTER = threading.Lock()

def get_file_lock(filename):
    lock = Config.FILE_LOCKS.get(filename)
    if lock is None:
        with _FILE_LOCKS_MASTER:
            lock = Config.FILE_LOCKS.get(filename)
            if lock is None:
                lock = threading.Lock()
                Config.FILE_LOCKS[filename] = lock
    return lock

def safe_json_save(filepath, data):
    parent = os.path.dirname(filepath)
    if parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent, exist_ok=True)
        except OSError:
            pass
    temp = filepath + '.tmp'
    # Retry transient failures (Windows sharing violations / AV locking the target
    # during os.replace). Returns True ONLY when the atomic replace actually landed.
    for attempt in range(6):
        try:
            with open(temp, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            if os.path.exists(filepath):
                os.replace(temp, filepath)
            else:
                os.rename(temp, filepath)
            return True
        except (PermissionError, OSError):
            time.sleep(0.05 * (attempt + 1))
        except Exception:
            return False
    return False

def safe_json_load(filepath, default=None):
    try:
        if os.path.isfile(filepath):
            with open(filepath, 'r', encoding='utf-8') as f:
                return json.load(f)
    except:
        pass
    return default if default is not None else []


POTENTIAL_COUPLES = OrderedDict()
COUPLES_MEMORY = 500
COUPLES_LOCK = threading.Lock()


EXIT_FLAG = False

def safe_exit(signum=None, frame=None):
    global EXIT_FLAG
    EXIT_FLAG = True
    print(f"\n{VISUAL.COLORS['warning']} Shutting down...{VISUAL.COLORS['reset']}")
    sys.exit(0)

# signal handlers are installed only when running the CLI directly


C = VISUAL.COLORS

GENERATION_SILENT = False

def print_success(msg):
    if not GENERATION_SILENT: print(f"{C['success']}{C['bold']} {msg}{C['reset']}")
def print_error(msg):
    if not GENERATION_SILENT: print(f"{C['error']}{C['bold']} {msg}{C['reset']}")
def print_warning(msg):
    if not GENERATION_SILENT: print(f"{C['warning']}{C['bold']}  {msg}{C['reset']}")
def print_info(msg):
    if not GENERATION_SILENT: print(f"{C['info']}ℹ️  {msg}{C['reset']}")
def print_rare(msg):
    if not GENERATION_SILENT: print(f"{C['rare']}{C['bold']} {msg}{C['reset']}")
def print_couple(msg):
    if not GENERATION_SILENT: print(f"{C['couple']}{C['bold']} {msg}{C['reset']}")
def print_activation(msg):
    if not GENERATION_SILENT: print(f"{C['primary']}{C['bold']} {msg}{C['reset']}")

def _log_worker(msg):
    """Worker/supervisor diagnostic to stderr; never silent even while GENERATION_SILENT."""
    try:
        sys.stderr.write(f"[worker] {msg}\n")
        sys.stderr.flush()
    except Exception:
        pass


BIO_SET_COUNTER = 0

try:
    from google.protobuf import descriptor_pool as _bio_dp
    from google.protobuf import symbol_database as _bio_sym_db
    from google.protobuf.internal import builder as _bio_builder
    _BIO_PROTO = (
        b'\n\ndata.proto\"\xbb\x01\n\x04\x44\x61ta'
        b'\x12\x0f\n\x07\x66ield_2\x18\x02 \x01(\x05'
        b'\x12\x1e\n\x07\x66ield_5\x18\x05 \x01(\x0b\x32\r.EmptyMessage'
        b'\x12\x1e\n\x07\x66ield_6\x18\x06 \x01(\x0b\x32\r.EmptyMessage'
        b'\x12\x0f\n\x07\x66ield_8\x18\x08 \x01(\t'
        b'\x12\x0f\n\x07\x66ield_9\x18\t \x01(\x05'
        b'\x12\x1f\n\x08\x66ield_11\x18\x0b \x01(\x0b\x32\r.EmptyMessage'
        b'\x12\x1f\n\x08\x66ield_12\x18\x0c \x01(\x0b\x32\r.EmptyMessage'
        b'\"\x0e\n\x0c\x45mptyMessageb\x06proto3'
    )
    _bio_builder.BuildMessageAndEnumDescriptors(
        _bio_dp.Default().AddSerializedFile(_BIO_PROTO), globals()
    )
    _bio_builder.BuildTopDescriptorsAndMessages(
        _bio_dp.Default().AddSerializedFile(_BIO_PROTO), 'bio_inline_pb2', globals()
    )
    _BioData      = _bio_sym_db.Default().GetSymbol('Data')
    _EmptyMessage = _bio_sym_db.Default().GetSymbol('EmptyMessage')
    BIO_PROTO_AVAILABLE = True
except Exception:
    BIO_PROTO_AVAILABLE = False

_BIO_SERVERS = {
    "IND": "https://client.ind.freefiremobile.com/UpdateSocialBasicInfo",
    "BD":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "SG":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "PK":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "ID":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "VN":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "TH":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "ME":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "BR":  "https://client.us.freefiremobile.com/UpdateSocialBasicInfo",
    "SAC": "https://client.us.freefiremobile.com/UpdateSocialBasicInfo",
    "CIS": "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "TW":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
    "US":  "https://client.us.freefiremobile.com/UpdateSocialBasicInfo",
    "NA":  "https://client.us.freefiremobile.com/UpdateSocialBasicInfo",
    "EU":  "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo",
}

_BIO_HEADERS = {
    "Expect":          "100-continue",
    "X-Unity-Version": "2018.4.12f1",
    "X-GA":            "v1 1",
    "ReleaseVersion":  "OB56",
    "Content-Type":    "application/x-www-form-urlencoded",
    "User-Agent":      "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
    "Connection":      "Keep-Alive",
    "Accept-Encoding": "gzip",
}

_BIO_AES_KEY = b'4>!?DMF*4U+:T$.4'
_BIO_AES_IV  = b'tru1*eN!tIC.b}j~'

def _bio_encrypt(data_bytes):
    if not AES_AVAILABLE:
        return data_bytes
    from Crypto.Cipher import AES as _AES
    from Crypto.Util.Padding import pad as _pad
    cipher = _AES.new(_BIO_AES_KEY, _AES.MODE_CBC, _BIO_AES_IV)
    return cipher.encrypt(_pad(data_bytes, _AES.block_size))

def _bio_guest_login(uid, password, client_ip=None):
    try:
        payload = {
            'uid':           str(uid),
            'password':      str(password),
            'response_type': 'token',
            'client_type':   '2',
            'client_secret': Config.HEX_KEY,
            'client_id':     '100067',
        }
        headers = {'User-Agent': 'GarenaMSDK/4.0.19P9(SM-M526B ;Android 13;pt;BR;)',
                   'Connection': 'Keep-Alive'}
        if client_ip:
            headers['X-Forwarded-For'] = client_ip
            headers['X-Real-IP'] = client_ip
        resp = requests.post(
            'https://100067.connect.garena.com/oauth/guest/token/grant',
            data=payload, headers=headers, timeout=8, verify=False
        )
        data = resp.json()
        return data.get('access_token'), data.get('open_id')
    except:
        return None, None

def _bio_major_login(access_token, open_id):
    try:
        import my_pb2 as _my_pb2
        import output_pb2 as _out_pb2
    except ImportError:
        return None

    _login_headers = {
        "User-Agent":      "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Connection":      "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type":    "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "X-GA":            "v1 1",
        "ReleaseVersion":  "OB56",
    }
    for p_type in [8, 3, 4, 6]:
        try:
            gd = _my_pb2.GameData()
            gd.timestamp     = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
            gd.game_name     = "free fire"
            gd.game_version  = 1
            gd.version_code  = Config.CLIENT_VERSION
            gd.os_info       = "Android OS 9 / API-28"
            gd.device_type   = "Handheld"
            gd.network_provider = "Verizon Wireless"
            gd.connection_type  = "WIFI"
            gd.screen_width  = 1280
            gd.screen_height = 960
            gd.dpi           = "240"
            gd.cpu_info      = "ARMv7 VFPv3 NEON VMH | 2400 | 4"
            gd.total_ram     = 5951
            gd.gpu_name      = "Adreno (TM) 640"
            gd.gpu_version   = "OpenGL ES 3.0"
            gd.user_id       = "Google|74b585a9-0268-4ad3-8f36-ef41d2e53610"
            gd.ip_address    = "172.190.111.97"
            gd.language      = "en"
            gd.open_id       = open_id
            gd.access_token  = access_token
            gd.platform_type = p_type
            gd.field_99      = str(p_type)
            gd.field_100     = str(p_type)

            encrypted = _bio_encrypt(gd.SerializeToString())
            resp = requests.post(
                "https://loginbp.ppmainecoonghj.com/MajorLogin",
                data=encrypted, headers=_login_headers,
                verify=False, timeout=10
            )
            if resp.status_code == 200:
                parsed = _extract_major_login_data(resp.content)
                if parsed.get("jwt_token"):
                    return parsed["jwt_token"]
                try:
                    msg = _out_pb2.Garena_420()
                    body = resp.content[64:] if len(resp.content) > 64 and resp.content[0] != 0x0a else resp.content
                    msg.ParseFromString(body)
                    token = getattr(msg, 'token', None)
                    if token:
                        return token
                except Exception:
                    pass
        except:
            continue
    return None

_CHARACTER_PRESETS = {
    "MAXIM":  {"role_id": 1, "cid": 102000007, "hid": 902000030},
    "SHIROU": {"role_id": 2, "cid": 102000026, "hid": 902026008},
    "HOMER":  {"role_id": 3, "cid": 102000037, "hid": 902034026},
}
_HOMER_PRESET_TEMPLATE_HEX = (
    "d940f16bec52a77f3f627b4acb238f4e5583120a2c85fc3c3b680c7553dea56a"
    "4905de64a727f555b0ae891df34bd15e59c89a35073ea79dd877cca5e904ecf6"
    "4734384fd051101a651f0fcca1a308a7fd2a09e907e271fe7dd610faba81f6fb"
)
_EMOTE_EQUIP_REQUEST = ("/ChooseEmote", "caf683222a25c7befeb51f59544db313")

def _encode_varint_bytes(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def _build_character_equip_requests(choice_name):
    key_name = (choice_name or "HOMER").upper()
    if key_name == "RANDOM":
        key_name = random.choice(list(_CHARACTER_PRESETS.keys()))
    preset = _CHARACTER_PRESETS.get(key_name, _CHARACTER_PRESETS["HOMER"])
    role_id = preset["role_id"]
    cid = preset["cid"]
    hid = preset["hid"]

    def enc_dict(d):
        pb = bytes(run_async(CrEaTe_ProTo(d)))
        return _bio_encrypt(pb).hex()

    if key_name == "HOMER":
        preset_hex = _HOMER_PRESET_TEMPLATE_HEX
    else:
        from Crypto.Util.Padding import unpad
        key_b = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
        iv_b  = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
        pt = unpad(AES.new(key_b, AES.MODE_CBC, iv_b).decrypt(bytes.fromhex(_HOMER_PRESET_TEMPLATE_HEX)), 16)
        new_pt = pt.replace(bytes.fromhex("a5cbd130"), _encode_varint_bytes(cid))
        preset_hex = _bio_encrypt(new_pt).hex()

    reqs = [
        ("/GiveAccountNewbieRoles", enc_dict({1: role_id})),
        ("/ClaimAvatarProficiencyAward", enc_dict({1: cid, 2: 1})),
        ("/ChooseHeadPic", enc_dict({1: hid})),
        ("/SelectPresetLoadout", preset_hex),
    ]
    return key_name, reqs

def equip_homer_and_emote(jwt_token, base_url=None, region="IND", client_ip=None,
                          session=None, equip_homer=True, equip_emote=True, character=None):
    """Auto-equip selected free character (Homer/Maxim/Shirou) + avatar + default emote."""
    if not jwt_token or (not equip_homer and not equip_emote):
        return False, False
    req_list = []
    if equip_homer:
        _, char_reqs = _build_character_equip_requests(character or Config.AVATAR_CHOICE)
        req_list.extend(char_reqs)
    if equip_emote:
        req_list.append(_EMOTE_EQUIP_REQUEST)

    candidates = []
    if base_url:
        candidates.append(base_url.rstrip('/'))
    reg_cfg = Config.ACTIVATION_REGIONS.get(region.upper(), Config.ACTIVATION_REGIONS['IND'])
    for u in (f"https://{reg_cfg.get('client_host', 'clientbp.ppmainecoonghj.com')}",
              "https://clientbp.ppmainecoonghj.com"):
        if u not in candidates:
            candidates.append(u)

    sess = session or requests.Session()
    homer_ok = False
    emote_ok = False
    for host_url in candidates:
        host = host_url.replace("https://", "").replace("http://", "").split("/")[0]
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "X-GA-SV": str(int(time.time())),
            "Authorization": f"Bearer {jwt_token}",
            "X-GA": "v1 1",
            "ReleaseVersion": Config.RELEASE_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
            "Host": host,
        }
        if client_ip:
            headers['X-Forwarded-For'] = client_ip
            headers['X-Real-IP'] = client_ip

        homer_hits = 0
        emote_hit = False
        failed_auth = False
        for path, hx in req_list:
            try:
                r = sess.post(f"{host_url}{path}", headers=headers, data=bytes.fromhex(hx),
                              verify=False, timeout=10)
                if r.status_code == 200:
                    if path == _EMOTE_EQUIP_REQUEST[0]:
                        emote_hit = True
                    else:
                        homer_hits += 1
                elif r.status_code == 401:
                    failed_auth = True
                    break
            except Exception:
                pass
        if homer_hits > 0:
            homer_ok = (homer_hits >= 2)
        if emote_hit:
            emote_ok = True
        if (not equip_homer or homer_ok) and (not equip_emote or emote_ok):
            break
        if not failed_auth and (homer_ok or emote_ok):
            break
    return homer_ok, emote_ok

def _bio_update(jwt_token, bio_text, region, base_url=None, session=None, client_ip=None):
    try:
        plain_bytes = bytes(run_async(CrEaTe_ProTo({
            2: 17, 5: b"", 6: b"", 8: bio_text, 9: 1, 11: b"", 12: b""
        })))
        encrypted = _bio_encrypt(plain_bytes)

        candidates = []
        if base_url:
            candidates.append(f"{base_url.rstrip('/')}/UpdateSocialBasicInfo")
        reg_url = _BIO_SERVERS.get(region.upper(), _BIO_SERVERS["IND"])
        for u in (reg_url, "https://clientbp.ppmainecoonghj.com/UpdateSocialBasicInfo"):
            if u not in candidates:
                candidates.append(u)

        sess = session or requests.Session()
        for url in candidates:
            try:
                host = url.replace("https://", "").replace("http://", "").split("/")[0]
                headers = _BIO_HEADERS.copy()
                headers['Authorization'] = f'Bearer {jwt_token}'
                headers['X-GA-SV'] = str(int(time.time()))
                headers['ReleaseVersion'] = Config.RELEASE_VERSION
                headers['Host'] = host
                if client_ip:
                    headers['X-Forwarded-For'] = client_ip
                    headers['X-Real-IP'] = client_ip
                r = sess.post(url, headers=headers, data=encrypted, verify=False, timeout=10)
                if r.status_code == 200:
                    return True
            except Exception:
                continue
        return False
    except Exception:
        return False

_PRINCESS_BIO_OPTIONS = [
    "[FF69B4]Made with love by Princess for AASHISH",
    "[FF69B4]With love by [00FFFF]Princess for AASHISH",
]

def _rand_origin_bio():
    import random as _r
    custom = (Config.BIO_TEXT or "").strip()
    if custom and len(custom) <= 50 and "Made with" in custom:
        return _r.choice(_PRINCESS_BIO_OPTIONS)
    return custom[:50] if custom else _r.choice(_PRINCESS_BIO_OPTIONS)

def set_account_bio(uid, password, bio_text, region="IND", existing_jwt=None, client_ip=None, base_url=None, session=None):
    global BIO_SET_COUNTER
    if not Config.AUTO_BIO:
        return False
    try:
        bio_to_use = bio_text if (bio_text and len(bio_text) <= 50) else _rand_origin_bio()
        jwt_token  = existing_jwt
        ml_url     = base_url

        if not jwt_token:
            access_token, open_id = _bio_guest_login(uid, password, client_ip=client_ip)
            if not access_token or not open_id:
                return False

            sess = session or requests.Session()
            login_result = _perform_major_login_sync(
                uid, password, access_token, open_id, region, sess, client_ip=client_ip
            )
            jwt_token = login_result.get("jwt_token", "")
            ml_url    = ml_url or login_result.get("ml_url")

        if not jwt_token:
            return False

        success = _bio_update(jwt_token, bio_to_use, region, base_url=ml_url, session=session, client_ip=client_ip)
        if success:
            with Config.LOCK:
                BIO_SET_COUNTER += 1
            return True
    except Exception:
        pass
    return False


ACCOUNT_RARITY_PATTERNS = {
    "REPEATED_DIGITS_4":       [r"(\d)\1{3,}", 3],
    "REPEATED_DIGITS_3":       [r"(\d)\1\1(\d)\2\2", 2],
    "SEQUENTIAL_5":            [r"(12345|23456|34567|45678|56789)", 4],
    "SEQUENTIAL_4":            [r"(0123|1234|2345|3456|34567|45678|5678|6789|9876|8765|7654|6543|5432|4321|3210)", 3],
    "PALINDROME_6":            [r"^(\d)(\d)(\d)\3\2\1$", 5],
    "PALINDROME_4":            [r"^(\d)(\d)\2\1$", 3],
    "SPECIAL_COMBINATIONS_HIGH":[r"(69|420|1337|007)", 4],
    "SPECIAL_COMBINATIONS_MED": [r"(100|200|300|400|500|666|777|888|999)", 2],
    "QUADRUPLE_DIGITS":        [r"(1111|2222|3333|4444|5555|6666|7777|8888|9999|0000)", 4],
    "MIRROR_PATTERN_HIGH":     [r"^(\d{2,3})\1$", 3],
    "MIRROR_PATTERN_MED":      [r"(\d{2})0\1", 2],
    "GOLDEN_RATIO":            [r"1618|0618", 3],
}

def effective_rarity_threshold():
    """Single source of truth so detection and saving never disagree on what counts as rare."""
    raw = Config.CUSTOM_RARITY_THRESHOLD if Config.USER_LEVEL in ["ADMIN", "OWNER"] else Config.RARITY_THRESHOLD
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return 1

def check_account_rarity(account_data):
    account_id = account_data.get("account_id", "")
    if account_id == "N/A" or not account_id:
        return False, None, None, 0
    rarity_score = 0
    detected_patterns = []
    for rarity_type, pattern_data in ACCOUNT_RARITY_PATTERNS.items():
        if re.search(pattern_data[0], account_id):
            rarity_score += pattern_data[1]
            detected_patterns.append(rarity_type)
    digits = [int(d) for d in account_id if d.isdigit()]
    if len(set(digits)) == 1 and len(digits) >= 4:
        rarity_score += 5; detected_patterns.append("UNIFORM_DIGITS")
    if len(digits) >= 4:
        diffs = [digits[i+1] - digits[i] for i in range(len(digits)-1)]
        if len(set(diffs)) == 1:
            rarity_score += 4; detected_patterns.append("ARITHMETIC_SEQUENCE")
    if len(account_id) <= 8 and account_id.isdigit() and int(account_id) < 1000000:
        rarity_score += 3; detected_patterns.append("LOW_ACCOUNT_ID")
    threshold = effective_rarity_threshold()
    if rarity_score >= threshold:
        reason = f"ID {account_id} — Score: {rarity_score} — Patterns: {', '.join(detected_patterns)}"
        return True, "RARE_ACCOUNT", reason, rarity_score
    return False, None, None, rarity_score

def check_account_couples(account_data, thread_id):
    account_id = account_data.get("account_id", "")
    if account_id == "N/A" or not account_id:
        return False, None, None
    with COUPLES_LOCK:
        for stored_id, stored_data in list(POTENTIAL_COUPLES.items()):
            couple_found, reason = check_account_couple_patterns(account_id, stored_data.get('account_id', ''))
            if couple_found:
                partner_data = stored_data
                del POTENTIAL_COUPLES[stored_id]
                return True, reason, partner_data
        POTENTIAL_COUPLES[account_id] = {
            'uid': account_data.get('uid',''), 'account_id': account_id,
            'name': account_data.get('name',''), 'password': account_data.get('password',''),
            'region': account_data.get('region',''), 'thread_id': thread_id,
            'timestamp': datetime.now().isoformat()
        }
        while len(POTENTIAL_COUPLES) > COUPLES_MEMORY:
            POTENTIAL_COUPLES.popitem(last=False)
    return False, None, None

def check_account_couple_patterns(a1, a2):
    if not a1 or not a2:
        return False, None
    numeric = a1.isdigit() and a2.isdigit()
    if numeric and abs(int(a1) - int(a2)) == 1:
        return True, f"Sequential IDs: {a1} & {a2}"
    if a1 == a2[::-1]:
        return True, f"Mirror IDs: {a1} & {a2}"
    if numeric:
        s = int(a1) + int(a2)
        if s % 1000 == 0 or s % 10000 == 0:
            return True, f"Complementary sum: {a1}+{a2}={s}"
    for ln in ['520','521','1314','3344']:
        if ln in a1 and ln in a2:
            return True, f"Both contain love number: {ln}"
    return False, None

def print_rarity_found(account_data, rarity_type, reason, rarity_score):
    import sys, time
    RED  = '\033[38;5;196m'
    RED2 = '\033[38;5;160m'
    B = VISUAL.COLORS['bold']; R = VISUAL.COLORS['reset']
    W = 54
    for _ in range(4):
        for ch in ['-','▒','▓','#','▓','▒']:
            sys.stdout.write(f"\r{RED}{B}+" + ch*W + f"+{R}")
            sys.stdout.flush(); time.sleep(0.010)
    print()
    print(f"{RED}{B}+{'='*W}+{R}")
    print(f"{RED}{B}|{'  RARE ACCOUNT FOUND!  '.center(W)}|{R}")
    print(f"{RED}{B}+{'='*W}+{R}")
    def row(k, v):
        line = f"  {k}: {v}"
        pad  = max(0, W - len(line) - 1)
        print(f"{RED}{B}|{R}  {RED2}{k}{R}: {RED}{B}{v}{R}{' '*pad}{RED}{B}|{R}")
    row(" Type   ", str(rarity_type))
    row("⭐ Score  ", str(rarity_score))
    row(" Name   ", account_data['name'])
    row(" UID    ", str(account_data['uid']))
    row(" Acct ID", account_data.get('account_id', 'N/A'))
    row(" Reason ", str(reason)[:45])
    print(f"{RED}{B}+{'='*W}+{R}")
    print(f"{RED}{B}|{'  SAVED TO RARE ACCOUNTS  '.center(W)}|{R}")
    print(f"{RED}{B}+{'='*W}+{R}\n")

def print_couples_found(account1, account2, reason):
    import sys, time
    GRN  = '\033[38;5;46m'
    GRN2 = '\033[38;5;40m'
    GRN3 = '\033[38;5;34m'
    B = VISUAL.COLORS['bold']; R = VISUAL.COLORS['reset']
    W = 58
    for ch in ['.','◇','◆','=']:
        sys.stdout.write(f"\r{GRN}{B}+" + ch*W + f"+{R}")
        sys.stdout.flush(); time.sleep(0.022)
    print()
    print(f"{GRN}{B}+{'='*W}+{R}")
    print(f"{GRN}{B}|{'  COUPLES ACCOUNT FOUND!  '.center(W)}|{R}")
    print(f"{GRN}{B}+{'='*W}+{R}")
    def row(k, v):
        line = f"  {k}: {v}"
        pad  = max(0, W - len(line) - 1)
        print(f"{GRN}{B}|{R}  {GRN3}{k}{R}: {GRN}{B}{v}{R}{' '*pad}{GRN}{B}|{R}")
    row(" Reason  ", str(reason))
    print(f"{GRN}{B}+{'-'*W}+{R}")
    print(f"{GRN}{B}|{'  ACCOUNT  1  '.center(W)}|{R}")
    row(" Name    ", account1['name'])
    row(" UID     ", str(account1.get('uid','N/A')))
    row(" Acct ID ", account1.get('account_id','N/A'))
    print(f"{GRN}{B}+{'-'*W}+{R}")
    print(f"{GRN}{B}|{'  ACCOUNT  2  '.center(W)}|{R}")
    row(" Name    ", account2['name'])
    row(" UID     ", str(account2.get('uid','N/A')))
    row(" Acct ID ", account2.get('account_id','N/A'))
    print(f"{GRN}{B}+{'='*W}+{R}")
    print(f"{GRN}{B}|{'  SAVED TO COUPLES FILE  '.center(W)}|{R}")
    print(f"{GRN}{B}+{'='*W}+{R}\n")


class AutoActivator:
    def __init__(self, max_workers=5, turbo_mode=True):
        self.key = b'4>!?DMF*4U+:T$.4'
        self.iv  = b'tru1*eN!tIC.b}j~'
        self.max_workers = max_workers
        self.turbo_mode  = turbo_mode
        self.session = requests.Session()
        self.stop_execution = False

    def encrypt_api(self, plain_text):
        if not AES_AVAILABLE: return plain_text
        try:
            plain_text = bytes.fromhex(plain_text)
            cipher = AES.new(self.key, AES.MODE_CBC, self.iv)
            return cipher.encrypt(pad(plain_text, AES.block_size)).hex()
        except:
            return None

    def parse_my_message(self, serialized_data):
        try:
            text = serialized_data.decode('utf-8', errors='ignore')
            jwt_start = text.find("eyJ")
            if jwt_start != -1:
                jwt_token = text[jwt_start:]
                second_dot = jwt_token.find(".", jwt_token.find(".") + 1)
                if second_dot != -1:
                    return jwt_token[:second_dot + 44], None, None
            return None, None, None
        except:
            return None, None, None

    def guest_token(self, uid, password, region='IND', client_ip=None):
        if self.stop_execution: return None, None
        region_config = Config.ACTIVATION_REGIONS.get(region, Config.ACTIVATION_REGIONS['IND'])
        url = region_config['guest_url']
        data = {
            "uid": f"{uid}", "password": f"{password}",
            "response_type": "token", "client_type": "2",
            "client_secret": Config.HEX_KEY, "client_id": "100067",
        }
        headers = {'User-Agent': _rand_ua(), 'Connection': 'Keep-Alive'}
        if client_ip:
            headers['X-Forwarded-For'] = client_ip
            headers['X-Real-IP'] = client_ip
        for attempt in range(3):
            try:
                timeout = 8 if self.turbo_mode else 15
                response = self.session.post(url, data=data, headers=headers, timeout=timeout, verify=False)
                if response.status_code == 200:
                    data_json = response.json()
                    return data_json.get('access_token'), data_json.get('open_id')
                elif response.status_code == 429:
                    pass
            except:
                pass
            if attempt < 2: pass
        return None, None

    def major_login(self, access_token, open_id, region='IND'):
        if self.stop_execution: return None
        region_config = Config.ACTIVATION_REGIONS.get(region, Config.ACTIVATION_REGIONS['IND'])
        url = region_config['major_login_url']
        login_host = url.replace("https://", "").replace("http://", "").split("/")[0]
        headers = {
            'X-Unity-Version': '2018.4.12f1', 'X-Ga-Sv': '1789534056',
            'ReleaseVersion': 'OB56',
            'Content-Type': 'application/x-www-form-urlencoded', 'X-GA': 'v1 1',
            'Accept': '*/*',
            'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Host': login_host, 'Connection': 'Keep-Alive',
        }
        region_code = "IN" if region.upper() == "IND" else region.upper()
        payload = build_safe_major_login_payload(open_id, access_token, region=region_code)
        if not payload: return None
        for attempt in range(3):
            try:
                timeout = 12 if self.turbo_mode else 18
                response = self.session.post(url, headers=headers, data=payload, verify=False, timeout=timeout)
                if response.status_code == 200 and len(response.content) > 0:
                    return response.content
            except:
                pass
            if attempt < 2: pass
        return None

    def GET_LOGIN_DATA(self, JWT_TOKEN, access_token, region='IND'):
        if self.stop_execution: return False
        region_config = Config.ACTIVATION_REGIONS.get(region, Config.ACTIVATION_REGIONS['IND'])
        url = region_config['get_login_data_url']
        client_host = region_config['client_host']
        region_code = "IN" if region.upper() == "IND" else region.upper()
        final_payload = build_get_login_data_payload(JWT_TOKEN, access_token, region=region_code)
        if not final_payload: return False
        headers = {
            'Authorization': f'Bearer {JWT_TOKEN}',
            'X-Unity-Version': '2018.4.12f1', 'X-GA': 'v1 1', 'X-Ga-Sv': '1789534056',
            'ReleaseVersion': 'OB56',
            'Content-Type': 'application/x-www-form-urlencoded',
            'Accept': '*/*',
            'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Host': client_host, 'Connection': 'close', 'Accept-Encoding': 'gzip, deflate, br',
        }
        for attempt in range(2):
            try:
                timeout = 8 if self.turbo_mode else 12
                response = self.session.post(url, headers=headers, data=final_payload, verify=False, timeout=timeout)
                if response.status_code == 200:
                    return True
            except:
                pass
            if attempt < 1: pass
        return False

    def activate_account(self, account_data):
        uid = account_data['uid']
        password = account_data['password']
        region = account_data.get('region', 'IND')
        client_ip = account_data.get('client_ip')
        if region not in Config.ACTIVATION_REGIONS:
            region = 'IND'
        access_token, open_id = self.guest_token(uid, password, region, client_ip=client_ip)
        if not access_token or not open_id: return False
        major_login_response = self.major_login(access_token, open_id, region)
        if not major_login_response: return False
        jwt_token, key, iv = self.parse_my_message(major_login_response)
        if not jwt_token: return False
        return self.GET_LOGIN_DATA(jwt_token, access_token, region)

auto_activator = AutoActivator(max_workers=5, turbo_mode=True)


def create_acc(region, session, is_ghost=False, client_ip=None, device_uuid=None):
    global _LAST_REG_AT
    if EXIT_FLAG:
        return None

    if not client_ip and Config.IP_ROTATION_ENABLED and not is_ghost:
        try:
            client_ip = IPRotator.get_random_ip(region)
        except Exception:
            client_ip = None

    max_attempts = Config.MAX_RETRIES

    for attempt in range(max_attempts):
        if EXIT_FLAG:
            return None
        try:
            _check_garena_cooldown()
            password = generate_custom_password()

            payload_register = json.dumps(
                {"app_id": 100067, "client_type": 2, "password": password, "source": 2},
                separators=(',', ':')
            )
            signature = hmac.new(Config.HEX_KEY.encode("utf-8"), payload_register.encode(), hashlib.sha256).hexdigest()
            timestamp = str(int(time.time() * 1000) + _rnd.randint(-999, 999))
            headers_reg = {
                "User-Agent": _rand_ua(),
                "Authorization": f"Signature {signature}",
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
                "Connection": "Keep-Alive",
                "Host": "100067.connect.garena.com",
                "X-Garena-Timestamp": timestamp,
            }
            if client_ip:
                headers_reg['X-Forwarded-For'] = client_ip
                headers_reg['X-Real-IP'] = client_ip

            resp_reg = None
            reg_hosts = (
                (Config.REGISTER_URL, "100067.connect.garena.com"),
                (Config.REGISTER_URL_ALT, "ffmconnect.live.gop.garenanow.com"),
                (Config.REGISTER_URL_ALT2, "ffmconnect.ppmainecoonghj.com"),
            )
            # Space out guest:register calls so parallel web workers don't trip Garena rate limits.
            with _REG_GAP_LOCK:
                _gap = _LAST_REG_AT + _REG_MIN_GAP - time.time()
                if _gap > 0:
                    time.sleep(_gap)
                _LAST_REG_AT = time.time()

            hit_429 = False
            for r_url, r_host in reg_hosts:
                h_try = dict(headers_reg)
                h_try["Host"] = r_host
                try:
                    rr = session.post(r_url, headers=h_try, data=payload_register, timeout=10, verify=False)
                    if rr.status_code == 200:
                        rj = rr.json()
                        if rj.get("code") == 0 and rj.get("data", {}).get("uid"):
                            resp_reg = rr
                            break
                        if rj.get("code") == 1006:
                            hit_429 = True
                    elif rr.status_code == 429:
                        hit_429 = True
                except Exception:
                    pass
            if resp_reg is None:
                if hit_429:
                    _trigger_garena_cooldown(6.0 + attempt * 2.0)
                continue
            reg_json = resp_reg.json()
            if reg_json.get("code") == 1006:
                _trigger_garena_cooldown(6.0 + attempt * 2.0)
                continue
            if reg_json.get("code") != 0:
                continue
            uid = reg_json['data']['uid']
            with Config.LOCK:
                Config.ATTEMPTS += 1

            access_token = None
            open_id = None
            token_body = {
                "uid": str(uid),
                "password": password,
                "response_type": "token",
                "client_type": "2",
                "client_secret": Config.HEX_KEY,
                "client_id": "100067",
            }
            headers_tok = {
                "User-Agent": _rand_ua(),
                "Content-Type": "application/x-www-form-urlencoded",
                "Connection": "Keep-Alive",
            }
            if client_ip:
                headers_tok['X-Forwarded-For'] = client_ip
                headers_tok['X-Real-IP'] = client_ip

            for tok_u_v1, tok_h_v1 in (
                (Config.TOKEN_URL, "100067.connect.garena.com"),
                ("https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant", "ffmconnect.live.gop.garenanow.com"),
                ("https://ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant", "ffmconnect.ppmainecoonghj.com"),
            ):
                try:
                    ht1 = dict(headers_tok)
                    ht1["Host"] = tok_h_v1
                    resp_tok = session.post(tok_u_v1, headers=ht1, data=token_body, timeout=10, verify=False)
                    if resp_tok.status_code == 200:
                        tok_json = resp_tok.json()
                        access_token = tok_json.get('access_token')
                        open_id      = tok_json.get('open_id')
                        if access_token and open_id:
                            break
                except Exception:
                    pass

            if not access_token or not open_id:
                v2_body = json.dumps({
                    "client_id": 100067,
                    "client_secret": Config.HEX_KEY,
                    "client_type": 2,
                    "password": password,
                    "response_type": "token",
                    "uid": int(uid),
                }, separators=(',', ':'))
                for tok_u, tok_h in (
                    (Config.TOKEN_URL_V2, "100067.connect.garena.com"),
                    (Config.TOKEN_URL_V2_ALT, "ffmconnect.live.gop.garenanow.com"),
                    (Config.TOKEN_URL_V2_ALT2, "ffmconnect.ppmainecoonghj.com"),
                ):
                    v2_headers = {
                        "User-Agent": _rand_ua(),
                        "Accept": "application/json",
                        "Content-Type": "application/json; charset=utf-8",
                        "Host": tok_h,
                        "Connection": "Keep-Alive",
                    }
                    if client_ip:
                        v2_headers['X-Forwarded-For'] = client_ip
                        v2_headers['X-Real-IP'] = client_ip
                    try:
                        resp_v2 = session.post(tok_u, headers=v2_headers, data=v2_body, timeout=10, verify=False)
                        if resp_v2.status_code == 200:
                            vj = resp_v2.json().get("data", {})
                            access_token = vj.get("access_token")
                            open_id      = vj.get("open_id")
                            if access_token and open_id:
                                break
                    except Exception:
                        pass

            if not access_token or not open_id:
                continue
            with Config.LOCK:
                Config.ATTEMPTS += 1

            if Config.RANDOM_NAME_MODE:
                reg_upper = region.upper()
                lang_code = "pt" if is_ghost else Config.REGION_LANG.get(reg_upper, "en")
                api_host = Config.LOGIN_HOST
                name = generate_api_nickname(session, open_id, lang=lang_code, host=api_host) or generate_random_name(random_mode=True)
            else:
                name = generate_random_name()
            api_config = {"id": "100067", "key": Config.API_KEY, "label": "API OB56 "}
            result = _major_register_and_login_sync(
                uid, password, access_token, open_id, name,
                region, api_config, session, is_ghost, client_ip=client_ip, device_uuid=device_uuid
            )
            if result and result.get("account_id", "N/A") != "N/A":
                return result
            continue

        except Exception:
            pass

    return None

def _major_register_and_login_sync(uid, password, access_token, open_id, name,
                                    region, api_config, session, is_ghost, client_ip=None, device_uuid=None):
    try:
        keystream = [0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,
                     0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30]
        field14 = bytes(ord(ch) ^ keystream[i % len(keystream)] for i, ch in enumerate(open_id))

        reg_upper = region.upper()
        lang_code = "pt" if is_ghost else Config.REGION_LANG.get(reg_upper, "en")
        host = Config.LOGIN_HOST
        register_url = f"https://{host}/MajorRegister"
        newbie_url   = f"https://{host}/ChooseNewbieChoice"

        cur_name = name
        reg_account_id = None
        for name_try in range(3):
            payload_fields = {
                1: cur_name, 2: access_token, 3: open_id,
                5: 102000007, 6: 4, 7: 1, 13: 1,
                14: field14, 15: lang_code, 16: 2,
                20: "1.135.3", 21: 1, 22: FIELD_22
            }
            proto_bytes = run_async(CrEaTe_ProTo(payload_fields))
            encrypted_payload = E_AEs(bytes(proto_bytes).hex())
            headers_reg = {
                "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
                "Authorization": "Bearer",
                "Content-Type": "application/x-www-form-urlencoded",
                "Host": host,
                "ReleaseVersion": Config.RELEASE_VERSION,
                "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
                "X-GA": "v1 1",
                "X-GA-SV": str(int(time.time())),
                "X-Unity-Version": "2018.4.12f1",
                "Connection": "Keep-Alive",
            }
            # MajorRegister rejects X-Forwarded-For on IND (BR_IP_FORBIDDEN_REGISTER).

            resp_reg = session.post(register_url, headers=headers_reg,
                                    data=encrypted_payload, verify=False, timeout=10)
            if resp_reg.status_code == 200 and resp_reg.content:
                reg_account_id = _extract_first_varint(resp_reg.content, 3)
                if reg_account_id:
                    break
            cur_name = generate_random_name(force_alnum=True)

        if not reg_account_id:
            return None

        # Best-effort ChooseNewbieChoice to clear initial onboarding choice cleanly
        try:
            nb_plain = run_async(CrEaTe_ProTo({1: int(reg_account_id), 2: 1, 3: 3}))
            nb_enc   = E_AEs(bytes(nb_plain).hex())
            nb_hdrs  = {
                "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
                "Authorization": "Bearer",
                "Content-Type": "application/x-www-form-urlencoded",
                "Host": host,
                "ReleaseVersion": Config.RELEASE_VERSION,
                "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
                "X-GA": "v1 1",
                "X-GA-SV": str(int(time.time())),
                "X-Unity-Version": "2018.4.12f1",
            }
            if client_ip:
                nb_hdrs['X-Forwarded-For'] = client_ip
                nb_hdrs['X-Real-IP'] = client_ip
            session.post(newbie_url, headers=nb_hdrs, data=nb_enc, verify=False, timeout=6)
        except Exception:
            pass

        device_uuid = device_uuid or _rand_uuid()
        login_result = _perform_major_login_sync(uid, password, access_token, open_id,
                                                  region, session, is_ghost, client_ip=client_ip,
                                                  device_uuid=device_uuid)
        account_id = login_result.get("account_id", "N/A")
        if account_id == "N/A" and reg_account_id:
            account_id = str(reg_account_id)
        jwt_token  = login_result.get("jwt_token", "")
        ml_key     = login_result.get("ml_key")
        ml_iv      = login_result.get("ml_iv")
        ml_ts      = login_result.get("ml_timestamp")
        ml_url     = login_result.get("ml_url")

        tcp_ok = False
        safe_skip_gl = False
        homer_ok = False
        emote_ok = False
        bio_ok = False
        chosen_char = Config.AVATAR_CHOICE
        if chosen_char == "RANDOM":
            chosen_char = random.choice(list(_CHARACTER_PRESETS.keys()))

        # Read noti/lock region from first MajorLogin JWT
        locked_reg = ""
        if jwt_token:
            try:
                pl_b64 = jwt_token.split('.')[1]
                pl_b64 += '=' * (-len(pl_b64) % 4)
                jd = json.loads(base64.urlsafe_b64decode(pl_b64).decode('utf-8'))
                locked_reg = jd.get("lock_region") or ""
            except Exception:
                pass

        # Ensure active_url always uses a working host for GetLoginData
        default_client = Config.ACTIVATION_REGIONS.get(reg_upper, {}).get('client_host', 'clientbp.ppmainecoonghj.com')
        if reg_upper == "IND" and ml_url and "client.ind.freefiremobile.com" in ml_url:
            ml_url = f"https://{default_client}"
        active_url = ml_url or f"https://{default_client}"

        if jwt_token and account_id != "N/A":
            want_cr = "RU" if reg_upper == "CIS" else ("EUROPE" if reg_upper == "EU" else reg_upper)
            if not is_ghost and (not locked_reg or locked_reg.upper() != want_cr):
                try:
                    if force_region_bind(region, jwt_token, client_ip=client_ip, session=session):
                        locked_reg = want_cr
                        # If account had no lock_region yet (e.g. SG), refresh JWT once so clientbp GetLoginData accepts it (not 401)
                        if not Config.SAFE_NO_GL_MODE:
                            refreshed = _perform_major_login_sync(
                                uid, password, access_token, open_id,
                                region, session, is_ghost, client_ip=client_ip,
                                device_uuid=device_uuid
                            )
                            if refreshed.get("jwt_token"):
                                jwt_token = refreshed["jwt_token"]
                                ml_key    = refreshed.get("ml_key") or ml_key
                                ml_iv     = refreshed.get("ml_iv") or ml_iv
                                ml_ts     = refreshed.get("ml_timestamp") or ml_ts
                                ml_url    = refreshed.get("ml_url") or ml_url
                                active_url = ml_url or active_url
                except Exception:
                    pass
            elif not locked_reg and not is_ghost:
                locked_reg = want_cr

            need_gl = not Config.SAFE_NO_GL_MODE
            if need_gl:
                region_code = "IN" if reg_upper == "IND" else reg_upper
                candidate_urls = []
                if ml_url:
                    candidate_urls.append(ml_url.rstrip('/'))
                for fallback_u in (f"https://{default_client}", "https://clientbp.ppmainecoonghj.com"):
                    if fallback_u not in candidate_urls:
                        candidate_urls.append(fallback_u)

                online_ip_port = None
                chat_ip_port = None
                for base_url in candidate_urls:
                    try:
                        oip, cip = _get_login_data_sync(
                            base_url, open_id, access_token, jwt_token, session,
                            client_ip=client_ip, region=region_code, device_uuid=device_uuid
                        )
                        if (oip and ":" in oip) or (cip and ":" in cip):
                            online_ip_port, chat_ip_port = oip, cip
                            tcp_ok = True
                            active_url = base_url
                            break
                    except Exception:
                        pass

            if (online_ip_port or chat_ip_port):
                tcp_ok = True
            else:
                safe_skip_gl = True

            homer_ok = False
            emote_ok = False
            bio_ok = False

        if not locked_reg and jwt_token:
            try:
                pl_b64 = jwt_token.split('.')[1]
                pl_b64 += '=' * (-len(pl_b64) % 4)
                jd = json.loads(base64.urlsafe_b64decode(pl_b64).decode('utf-8'))
                locked_reg = jd.get("lock_region") or jd.get("noti_region") or ""
            except Exception:
                pass

        return {
            "uid": uid, "password": password, "name": cur_name,
            "region": "GHOST" if is_ghost else region,
            "locked_region": locked_reg,
            "status": "success", "account_id": account_id,
            "jwt_token": jwt_token, "access_token": access_token,
            "open_id": open_id, "platform": 4,
            "ml_url": active_url, "api_label": api_config["label"],
            "ml_key": ml_key, "ml_iv": ml_iv, "ml_timestamp": ml_ts,
            "functional_addrs": online_ip_port, "informational_addrs": chat_ip_port,
            "tcp_activated": tcp_ok,
            "safe_skip_gl": safe_skip_gl,
            "homer_equipped": homer_ok,
            "equipped_character": chosen_char if homer_ok else "",
            "emote_equipped": emote_ok,
            "bio_set": bio_ok,
            "client_ip": client_ip,
        }
    except Exception:
        return None

def _rand_hex(n):
    return ''.join(random.choices('0123456789abcdef', k=n))

def _rand_uuid():
    return f"{_rand_hex(8)}-{_rand_hex(4)}-{_rand_hex(4)}-{_rand_hex(4)}-{_rand_hex(12)}"

_REGION_CITY = {
    "IND": ("Coimbatore", "TN"),
    "IN":  ("Coimbatore", "TN"),
    "BD":  ("Dhaka", "C"),
    "SG":  ("Singapore", "SG"),
    "ID":  ("Jakarta", "JK"),
    "TH":  ("Bangkok", "BKK"),
    "VN":  ("Hanoi", "HN"),
    "ME":  ("Dubai", "DU"),
    "PK":  ("Karachi", "SD"),
    "TW":  ("Taipei", "TPE"),
    "CIS": ("Moscow", "MOW"),
    "RU":  ("Moscow", "MOW"),
    "SAC": ("Buenos Aires", "BA"),
    "BR":  ("Sao Paulo", "SP"),
    "EU":  ("Berlin", "BE"),
    "EUROPE": ("Berlin", "BE"),
    "NA":  ("New York", "NY"),
    "US":  ("New York", "NY"),
}

def _build_ob56_login_dict(open_id, access_token, client_ip=None, region="IN", device_uuid=None, is_get_login=False):
    open_id_b = open_id.encode() if isinstance(open_id, str) else open_id
    access_token_b = access_token.encode() if isinstance(access_token, str) else access_token
    reg_u = region.upper()
    if reg_u == "IN":
        reg_u = "IND"
    target_26 = "RU" if reg_u == "CIS" else ("EUROPE" if reg_u == "EU" else reg_u)
    dev_uid = device_uuid or _rand_uuid()
    city, state = _REGION_CITY.get(reg_u, ("Khulna", "D"))
    if reg_u == "IND":
        out = {
            3:  datetime.now(timezone.utc).replace(tzinfo=None).strftime('%Y-%m-%d %H:%M:%S'),
            4:  b'free fire',
            5:  1,
            7:  "1.135.3",
            8:  "Android OS 14 / API-34 (UP1A.231005.007/E156BXXS6AYD4)",
            9:  b'Handheld',
            10: "airtel",
            11: "4G",
            12: 2340,
            13: 1080,
            14: b'295',
            15: "ARM64 FP ASIMD AES | 2200 | 8",
            16: 5586,
            17: "Mali-G57 MC2",
            18: "OpenGL ES 3.2 v1.r38p1",
            19: f'Google|{dev_uid}',
            20: client_ip if client_ip else "103.212.144.10",
            21: "hi",
            22: open_id_b,
            23: b'4',
            24: b'Handheld',
            25: "samsung SM-A155F",
            26: "IND",
            29: access_token_b,
            30: 1,
            41: "airtel",
            42: "4G",
            57: b'7428b253defc164018c604a1ebbfebdf',
            60: 108009,
            61: 3859,
            62: 5023,
            63: 3,
            64: 3987,
            65: 108009,
            66: 3987,
            67: 108009,
            73: 3,
            74: b'/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64',
            76: 3,
            77: b'dd9d4c174e0472d34b7fd34bd5924bc9|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk',
            78: 3, 79: 2,
            81: b'64',
            83: b'2019121489',
            85: 3,
            86: b'OpenGLES2',
            87: 8191,
            88: 4,
            90: city if city != "Khulna" else "Coimbatore",
            91: state if state != "D" else "TN",
            92: random.randint(8000, 18000),
            93: b'android',
            94: b'KqsHT54jON6bxITmlrRyOrXWBqKqZ4BoqPzT/mhtriAfRt2dt7gC8pnAJfj11alcEUA5sD8BshSYQhxXT9RFmU6YzcI1FKK4MwxJcF4+kvelPD1H',
            95: 111207,
            96: b'{"cur_rate":null,"support_etc2":false}',
            97: 1,
            98: 1,
            99: b'0' if is_get_login else b'4',
            100: b'4',
            102: _GETLOGIN_OB56_F102,
            104: 11921,
            105: 1,
            106: b'https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87',
            107: b'1.763c4ba554933976',
            108: FIELD_22,
        }
        if is_get_login:
            out[103] = 1
        return out

    out = {
        3:  datetime.now(timezone.utc).replace(tzinfo=None).strftime('%Y-%m-%d %H:%M:%S'),
        4:  b'free fire',
        5:  1,
        7:  "1.135.3",
        8:  "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)",
        9:  b'Handheld',
        10: "airtel",
        11: "CarrierDataNetwork",
        12: 1672,
        13: 750,
        14: b'338',
        15: "ARMv7 VFPv3 NEON | 2002 | 8",
        16: 3702,
        17: "Mali-G52",
        18: "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8",
        19: f'Google|{dev_uid}',
        20: client_ip if client_ip else ("103.212.144.10" if reg_u == "IND" else "103.145.210.140"),
        21: "en",
        22: open_id_b,
        23: b'4',
        24: b'Handheld',
        25: "samsung SM-E135F",
        26: target_26,
        29: access_token_b,
        30: 1,
        41: "airtel",
        42: "Cellular",
        57: b'7428b253defc164018c604a1ebbfebdf',
        60: 52037,
        61: 5355,
        62: 3723,
        63: 3,
        64: 5483,
        65: 52037,
        66: 5483,
        67: 52037,
        73: 1,
        74: b'/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64',
        76: 1,
        77: b'2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk',
        78: 3, 79: 2,
        81: b'64',
        83: b'2019121489',
        85: 3,
        86: b'OpenGLES2',
        87: 8191,
        88: 4,
        90: city,
        91: state,
        92: random.randint(8000, 18000),
        93: b'android',
        94: b'KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG',
        95: 111107,
        96: b'{"cur_rate":null,"support_etc2":false}',
        97: 1,
        98: 1,
        99: b'0' if is_get_login else b'4',
        100: b'4',
        102: _GETLOGIN_OB56_F102,
        104: 53792,
        105: 1,
        106: b'https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685',
        107: b'1.d730388340c30660',
        108: FIELD_22,
    }
    if is_get_login:
        out[103] = 1
    return out

def _encrypt_major_login_proto(open_id, access_token, client_ip=None, region="IN", device_uuid=None):
    if not AES_AVAILABLE:
        return None
    try:
        payload_dict = _build_ob56_login_dict(open_id, access_token, client_ip=client_ip, region=region, device_uuid=device_uuid, is_get_login=False)
        proto_bytes = run_async(CrEaTe_ProTo(payload_dict))
        key_b = b'4>!?DMF*4U+:T$.4'
        iv_b  = b'tru1*eN!tIC.b}j~'
        cipher = AES.new(key_b, AES.MODE_CBC, iv_b)
        return cipher.encrypt(pad(bytes(proto_bytes), AES.block_size))
    except Exception:
        return None

def _perform_major_login_sync(uid, password, access_token, open_id, region, session, is_ghost=False, client_ip=None, device_uuid=None):
    reg_upper = region.upper()
    if reg_upper in ("IND", "IN"):
        url = "https://loginbp.freefireind.in/MajorLogin"
    else:
        url = Config.MAJOR_LOGIN_URL
    login_host = url.replace("https://", "").replace("http://", "").split("/")[0]
    headers = {
        "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
        "Authorization": "Bearer",
        "Content-Type": "application/x-www-form-urlencoded",
        "Host": login_host,
        "ReleaseVersion": Config.RELEASE_VERSION,
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1", "X-GA-SV": str(int(time.time())), "X-Unity-Version": "2018.4.12f1",
    }
    if client_ip:
        headers['X-Forwarded-For'] = client_ip
        headers['X-Real-IP'] = client_ip

    final_payload = None
    region_code = "IN" if reg_upper == "IND" else reg_upper
    dev_uid = device_uuid or _rand_uuid()
    if AES_AVAILABLE:
        try:
            final_payload = _encrypt_major_login_proto(open_id, access_token, client_ip=client_ip, region=region_code, device_uuid=dev_uid)
        except Exception:
            final_payload = None
    if final_payload is None:
        final_payload = build_safe_major_login_payload(open_id, access_token, client_ip=client_ip, region=region_code, device_uuid=dev_uid)
    if final_payload is None:
        return {"account_id": "N/A", "jwt_token": "",
                "ml_key": None, "ml_iv": None, "ml_timestamp": None, "ml_url": None}

    for attempt in range(4):
        try:
            headers["X-GA-SV"] = str(int(time.time()))
            response = session.post(url, headers=headers, data=final_payload, verify=False, timeout=10)
            if response.status_code not in (200, 201) or len(response.content) < 10:
                if attempt < 3:
                    time.sleep(0.15)
                continue

            parsed = _extract_major_login_data(response.content)
            if parsed.get("jwt_token"):
                return parsed
        except Exception:
            pass

    return {"account_id": "N/A", "jwt_token": "",
            "ml_key": None, "ml_iv": None, "ml_timestamp": None, "ml_url": None}


def _build_auth_token_hex(account_id, jwt_token, timestamp, key_bytes, iv_bytes):
    try:
        uid_hex = f"{int(account_id):x}".zfill(16)
        ts_hex = f"{int(timestamp):x}"
        if len(ts_hex) % 2:
            ts_hex = "0" + ts_hex

        cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
        encrypted_token = cipher.encrypt(pad(jwt_token.encode(), AES.block_size))
        encrypted_hex   = encrypted_token.hex()
        enc_len_hex     = f"{len(encrypted_hex) // 2:02x}"

        return f"0115{uid_hex}{ts_hex}00000{enc_len_hex}{encrypted_hex}"
    except Exception:
        return None

def _get_login_data_sync(base_url, open_id, access_token, jwt_token, session, client_ip=None, region="IN", device_uuid=None):
    try:
        payload = build_get_login_data_payload(jwt_token, access_token, client_ip=client_ip, region=region, device_uuid=device_uuid)
        if payload is None:
            return None, None
        url = f"{base_url.rstrip('/')}/GetLoginData"
        host = base_url.replace("https://", "").replace("http://", "").split("/")[0]
        headers = {
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {jwt_token}",
            "Connection": "Keep-Alive",
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": host,
            "ReleaseVersion": Config.RELEASE_VERSION,
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": "2018.4.12f1",
        }
        resp = session.post(url, headers=headers, data=payload, verify=False, timeout=10)
        if resp.status_code == 200 and resp.content:
            online_ip_port = None
            chat_ip_port = None
            if NEW_PROTO_AVAILABLE:
                try:
                    data = PorTs_pb2.GetLoginData()
                    data.ParseFromString(resp.content)
                    online_ip_port = data.Online_IP_Port if data.Online_IP_Port else None
                    chat_ip_port   = data.AccountIP_Port if data.AccountIP_Port else None
                except Exception:
                    pass
            if not online_ip_port and not chat_ip_port:
                parsed = _parse_proto_fields(resp.content)
                b14 = parsed.get(14, [None])[0]
                b32 = parsed.get(32, [None])[0]
                if isinstance(b14, bytes):
                    online_ip_port = b14.decode("utf-8", errors="ignore")
                if isinstance(b32, bytes):
                    chat_ip_port = b32.decode("utf-8", errors="ignore")
            return online_ip_port, chat_ip_port
    except Exception:
        pass
    return None, None

def force_region_bind(region, jwt_token, client_ip=None, session=None):
    """OB55: bind the freshly created account to the requested region via ChooseRegion."""
    try:
        if not jwt_token:
            return False
        url = Config.CHOOSE_REGION_URL
        region_code = "RU" if region.upper() == "CIS" else ("EUROPE" if region.upper() == "EU" else region.upper())
        proto_data = run_async(CrEaTe_ProTo({1: region_code}))
        encrypted = E_AEs(bytes(proto_data).hex())
        headers = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
            "Host": Config.LOGIN_HOST,
            "Connection": "Keep-Alive",
            "X-GA-SV": str(int(time.time())),
            "Authorization": f"Bearer {jwt_token}",
            "X-GA": "v1 1", "ReleaseVersion": Config.RELEASE_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
        }
        if client_ip:
            headers['X-Forwarded-For'] = client_ip
            headers['X-Real-IP'] = client_ip
        sess = session or requests.Session()
        resp = sess.post(url, headers=headers, data=encrypted, verify=False, timeout=8)
        return resp.status_code == 200
    except Exception:
        return False

async def _tcp_connect_and_activate(ip, port, auth_hex, server_name, duration=0.15):
    try:
        reader, writer = await asyncio.open_connection(ip, int(port), ssl=False)
        writer.write(bytes.fromhex(auth_hex))
        await writer.drain()
        await asyncio.sleep(duration)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False

def _activate_via_tcp(account_id, jwt_token, timestamp, key_bytes, iv_bytes,
                      open_id, access_token, ml_url, session, client_ip=None, region="IN"):
    try:
        if not (key_bytes and iv_bytes and timestamp and ml_url):
            return False

        online_ip_port, chat_ip_port = _get_login_data_sync(
            ml_url, open_id, access_token, jwt_token, session, client_ip=client_ip, region=region
        )
        if not online_ip_port and not chat_ip_port:
            return False

        auth_hex = _build_auth_token_hex(account_id, jwt_token, timestamp, key_bytes, iv_bytes)
        if not auth_hex:
            return False

        async def _run():
            tasks = []
            if online_ip_port and ":" in online_ip_port:
                ip, port = online_ip_port.split(":")
                tasks.append(_tcp_connect_and_activate(ip, port, auth_hex, "Online"))
            if chat_ip_port and ":" in chat_ip_port:
                ip, port = chat_ip_port.split(":")
                tasks.append(_tcp_connect_and_activate(ip, port, auth_hex, "Chat"))
            if tasks:
                results = await asyncio.gather(*tasks, return_exceptions=True)
                return any(r is True for r in results)
            return False

        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(_run())
        finally:
            loop.close()
        return result
    except Exception:
        return False


class MajorLoginAutoUpdater:
    """Self-adaptive Major Login system with reverse engineering capabilities"""
    
    PROTOCOL_VERSIONS = {
        'OB56': {'version': '1.135.3', 'client_code': '2019121489', 'release': 'OB56'},
        'OB57': {'version': '1.136.0', 'client_code': '2019121490', 'release': 'OB57'},
    }
    
    KNOWN_LOGIN_URLS = [
        'https://loginbp.ppmainecoonghj.com/MajorLogin',
        'https://login.ind.freefiremobile.com/MajorLogin',
        'https://loginbp.ind.freefiremobile.com/MajorLogin',
        'https://loginbp.freefiremobile.com/MajorLogin',
    ]
    
    URL_PATTERNS = [
        'loginbp.{domain}/MajorLogin',
        'login.{region}.freefiremobile.com/MajorLogin',
        'loginbp.{region}.freefiremobile.com/MajorLogin',
    ]
    
    KNOWN_DOMAINS = [
        'ppmainecoonghj.com',
        'ggbluefox.com',
        'ggpolarbear.com',
        'freefiremobile.com',
        'ppmaine.com',
        'garena.com',
    ]
    
    CURRENT_PROTOCOL = 'OB56'
    CURRENT_URL = None
    WORKING_CONFIGS = {}
    FAILED_CONFIGS = set()
    FAILED_URLS = set()
    DISCOVERED_URLS = set()
    LAST_ERROR_INFO = {}
    CONFIG_FILE = os.path.join(Config.CURRENT_DIR, 'major_login_config.json')
    
    @classmethod
    def load_saved_config(cls):
        """Load saved configuration from previous sessions"""
        try:
            if os.path.exists(cls.CONFIG_FILE):
                with open(cls.CONFIG_FILE, 'r', encoding='utf-8') as f:
                    config = json.load(f)
                    loaded_proto = config.get('current_protocol', 'OB56')
                    cls.CURRENT_PROTOCOL = loaded_proto if loaded_proto in cls.PROTOCOL_VERSIONS else 'OB56'
                    cls.CURRENT_URL = config.get('current_url', None)
                    
                    discovered = config.get('discovered_urls', [])
                    for url in discovered:
                        if url not in cls.KNOWN_LOGIN_URLS:
                            cls.KNOWN_LOGIN_URLS.insert(0, url)
                    
                    working = config.get('working_configs', {})
                    cls.WORKING_CONFIGS = {k: tuple(v) for k, v in working.items()}
                    
                    return True
        except:
            pass
        return False
    
    @classmethod
    def save_config(cls):
        """Save current configuration for future sessions"""
        try:
            config = {
                'current_protocol': cls.CURRENT_PROTOCOL,
                'current_url': cls.CURRENT_URL,
                'discovered_urls': list(cls.DISCOVERED_URLS),
                'working_configs': {k: list(v) for k, v in cls.WORKING_CONFIGS.items()},
                'saved_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            }
            with open(cls.CONFIG_FILE, 'w', encoding='utf-8') as f:
                json.dump(config, f, indent=2)
        except:
            pass
    
    @classmethod
    def detect_protocol_version(cls, response_bytes):
        """Detect protocol version from server response"""
        try:
            if not response_bytes or len(response_bytes) < 10:
                return None
            
            text = response_bytes.decode('latin-1', errors='ignore')
            
            for version, config in cls.PROTOCOL_VERSIONS.items():
                if config['version'] in text or config['release'] in text:
                    return version
            
            return cls.CURRENT_PROTOCOL
        except:
            return cls.CURRENT_PROTOCOL
    
    @classmethod
    def get_protocol_config(cls, version=None):
        """Get protocol configuration for a version"""
        if version is None:
            version = cls.CURRENT_PROTOCOL
        return cls.PROTOCOL_VERSIONS.get(version, cls.PROTOCOL_VERSIONS['OB56'])
    
    @classmethod
    def try_login_with_adaptation(cls, open_id, access_token, region="IN", client_ip=None):
        """Try login with automatic protocol and URL adaptation"""
        protocols_to_try = ['OB56', 'OB57']
        
        urls_to_try = [cls.CURRENT_URL] if cls.CURRENT_URL else cls.KNOWN_LOGIN_URLS
        urls_to_try = [u for u in urls_to_try if u not in cls.FAILED_URLS]
        
        if not urls_to_try:
            cls.FAILED_URLS.clear()
            urls_to_try = cls.KNOWN_LOGIN_URLS
        
        for login_url in urls_to_try:
            for protocol in protocols_to_try:
                config_key = f"{protocol}_{region}_{login_url}"
                
                if config_key in cls.FAILED_CONFIGS:
                    continue
                
                try:
                    payload = build_safe_major_login_payload(
                        open_id, access_token, 
                        client_ip=client_ip, 
                        region=region,
                        protocol_version=protocol
                    )
                    
                    if not payload:
                        continue
                    
                    headers = {
                        'X-Unity-Version': '2018.4.12f1',
                        'X-Ga-Sv': '1789534056',
                        'ReleaseVersion': protocol,
                        'Content-Type': 'application/x-www-form-urlencoded',
                        'X-GA': 'v1 1',
                        'Accept': '*/*',
                        'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                        'Connection': 'Keep-Alive',
                    }
                    
                    if client_ip:
                        headers['X-Forwarded-For'] = client_ip
                        headers['X-Real-IP'] = client_ip
                    
                    response = requests.post(
                        login_url, 
                        headers=headers,
                        data=payload, 
                        verify=False, 
                        timeout=15
                    )
                    
                    if response.status_code == 200 and len(response.content) > 0:
                        cls.WORKING_CONFIGS[config_key] = (protocol, login_url)
                        cls.CURRENT_PROTOCOL = protocol
                        cls.CURRENT_URL = login_url
                        cls.save_config()
                        return response.content
                    
                    cls.FAILED_CONFIGS.add(config_key)
                    
                except Exception as e:
                    cls.FAILED_CONFIGS.add(config_key)
                    continue
            
            cls.FAILED_URLS.add(login_url)
        
        return None
    
    @classmethod
    def update_protocol_from_response(cls, response_bytes):
        """Update current protocol based on server response"""
        detected = cls.detect_protocol_version(response_bytes)
        if detected and detected != cls.CURRENT_PROTOCOL:
            cls.CURRENT_PROTOCOL = detected
            return True
        return False
    
    @classmethod
    def extract_protocol_from_error(cls, error_response, headers=None):
        """Reverse engineer protocol version from error response"""
        try:
            if not error_response:
                return None
            
            text = error_response.decode('latin-1', errors='ignore') if isinstance(error_response, bytes) else str(error_response)
            
            import re
            
            version_match = re.search(r'version["\s:=]+(\d+\.\d+\.\d+)', text, re.IGNORECASE)
            if version_match:
                found_version = version_match.group(1)
                for proto, config in cls.PROTOCOL_VERSIONS.items():
                    if config['version'] == found_version:
                        return proto
            
            ob_match = re.search(r'(OB\d{2})', text, re.IGNORECASE)
            if ob_match:
                found_ob = ob_match.group(1).upper()
                if found_ob in cls.PROTOCOL_VERSIONS:
                    return found_ob
            
            code_match = re.search(r'client[_\s]?code["\s:=]+(\d{10})', text, re.IGNORECASE)
            if code_match:
                found_code = code_match.group(1)
                for proto, config in cls.PROTOCOL_VERSIONS.items():
                    if config['client_code'] == found_code:
                        return proto
            
            if headers:
                for key, value in headers.items():
                    if 'version' in key.lower() or 'release' in key.lower():
                        for proto, config in cls.PROTOCOL_VERSIONS.items():
                            if config['version'] in str(value) or config['release'] in str(value):
                                return proto
            
            return None
        except:
            return None
    
    @classmethod
    def discover_urls_for_region(cls, region):
        """Discover potential Major Login URLs for a region using reverse engineering"""
        discovered = []
        region_lower = region.lower()
        region_upper = region.upper()
        
        region_urls = [
            f'https://login.{region_lower}.freefiremobile.com/MajorLogin',
            f'https://loginbp.{region_lower}.freefiremobile.com/MajorLogin',
            f'https://loginbp.{region_lower}.ppmaine.com/MajorLogin',
            f'https://login{region_lower}.freefiremobile.com/MajorLogin',
        ]
        
        for domain in cls.KNOWN_DOMAINS:
            region_urls.append(f'https://loginbp.{domain}/MajorLogin')
            region_urls.append(f'https://login.{domain}/MajorLogin')
        
        for url in region_urls:
            if url not in cls.FAILED_URLS and url not in cls.KNOWN_LOGIN_URLS:
                discovered.append(url)
                cls.DISCOVERED_URLS.add(url)
        
        return discovered
    
    @classmethod
    def try_discovered_urls(cls, open_id, access_token, region="IN", client_ip=None):
        """Try login with discovered URLs"""
        discovered = cls.discover_urls_for_region(region)
        protocols_to_try = ['OB56', 'OB57', 'OB58']
        
        for login_url in discovered:
            for protocol in protocols_to_try:
                try:
                    payload = build_safe_major_login_payload(
                        open_id, access_token,
                        client_ip=client_ip,
                        region=region,
                        protocol_version=protocol
                    )
                    
                    if not payload:
                        continue
                    
                    headers = {
                        'X-Unity-Version': '2018.4.12f1',
                        'X-Ga-Sv': '1789534056',
                        'ReleaseVersion': protocol,
                        'Content-Type': 'application/x-www-form-urlencoded',
                        'X-GA': 'v1 1',
                        'Accept': '*/*',
                        'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
                        'Connection': 'Keep-Alive',
                    }
                    
                    response = requests.post(
                        login_url,
                        headers=headers,
                        data=payload,
                        verify=False,
                        timeout=10
                    )
                    
                    if response.status_code == 200 and len(response.content) > 0:
                        cls.KNOWN_LOGIN_URLS.insert(0, login_url)
                        cls.CURRENT_URL = login_url
                        cls.CURRENT_PROTOCOL = protocol
                        cls.DISCOVERED_URLS.add(login_url)
                        cls.save_config()
                        return response.content
                    
                    detected = cls.extract_protocol_from_error(response.content, response.headers)
                    if detected:
                        cls.CURRENT_PROTOCOL = detected
                        
                except:
                    continue
        
        return None
    
    @classmethod
    def auto_discover_and_login(cls, open_id, access_token, region="IN", client_ip=None):
        """Main entry point: try known URLs first, then discover new ones"""
        result = cls.try_login_with_adaptation(open_id, access_token, region, client_ip)
        if result:
            return result
        
        result = cls.try_discovered_urls(open_id, access_token, region, client_ip)
        if result:
            return result
        
        return None

def build_safe_major_login_payload(open_id, access_token, client_ip=None, region="IN", protocol_version=None, device_uuid=None):
    return _encrypt_major_login_proto(open_id, access_token, client_ip=client_ip, region=region, device_uuid=device_uuid)

def parse_safe_major_login_response(response_bytes):
    if not response_bytes or len(response_bytes) < 10:
        return None
    parsed = _extract_major_login_data(response_bytes)
    if parsed.get("jwt_token"):
        return {
            'token': parsed['jwt_token'],
            'key': parsed['ml_key'].hex() if parsed.get('ml_key') else None,
            'iv': parsed['ml_iv'].hex() if parsed.get('ml_iv') else None,
            'region': parsed.get('region'),
            'url': parsed.get('ml_url'),
        }
    return None

def major_login_safe(access_token, open_id, client_ip=None, region="IND"):
    region_code = "IN" if region.upper() == "IND" else region.upper()
    
    response_content = MajorLoginAutoUpdater.auto_discover_and_login(
        open_id, access_token, region=region_code, client_ip=client_ip
    )
    
    if response_content:
        MajorLoginAutoUpdater.update_protocol_from_response(response_content)
        return response_content
    
    return None

_GETLOGIN_OB56_F102 = bytes.fromhex(
    "4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162"
)
_GETLOGIN_OB56_F108 = FIELD_22

def build_get_login_data_payload(jwt_token, access_token, client_ip=None, region="IN", device_uuid=None):
    if not AES_AVAILABLE:
        return None
    try:
        token_payload_b64 = jwt_token.split('.')[1]
        token_payload_b64 += '=' * ((4 - len(token_payload_b64) % 4) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(token_payload_b64).decode('utf-8'))
        external_id   = decoded['external_id']
        signature_md5 = decoded['signature_md5']

        payload_dict = _build_ob56_login_dict(external_id, access_token, client_ip=client_ip, region=region, device_uuid=device_uuid, is_get_login=True)
        payload_dict[57] = signature_md5.encode() if isinstance(signature_md5, str) else signature_md5
        proto_bytes = run_async(CrEaTe_ProTo(payload_dict))
        key = b'4>!?DMF*4U+:T$.4'
        iv  = b'tru1*eN!tIC.b}j~'
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return cipher.encrypt(pad(bytes(proto_bytes), AES.block_size))
    except Exception:
        return None

def get_login_data_safe(jwt_token, access_token, base_url, client_ip=None, region="IN", device_uuid=None):
    payload = build_get_login_data_payload(jwt_token, access_token, client_ip=client_ip, region=region, device_uuid=device_uuid)
    if not payload:
        return False
    url = f"{base_url.rstrip('/')}/GetLoginData"
    headers = {
        'Authorization': f'Bearer {jwt_token}',
        'X-Unity-Version': '2018.4.12f1',
        'X-GA-SV': str(int(time.time())),
        'X-GA': 'v1 1',
        'ReleaseVersion': Config.RELEASE_VERSION,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Accept': '*/*',
        'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
        'Connection': 'close',
        'Accept-Encoding': 'deflate, gzip',
    }
    try:
        response = requests.post(url, headers=headers, data=payload, verify=False, timeout=10)
        if response.status_code != 200 or not response.content:
            return False
        if NEW_PROTO_AVAILABLE:
            try:
                data = PorTs_pb2.GetLoginData()
                data.ParseFromString(response.content)
                online  = getattr(data, "Online_IP_Port", "") or ""
                account = getattr(data, "AccountIP_Port", "") or ""
                if ":" in online or ":" in account:
                    return True
            except Exception:
                pass
        parsed = _parse_proto_fields(response.content)
        for fn in (14, 32):
            val = parsed.get(fn, [None])[0]
            if isinstance(val, bytes) and b":" in val:
                return True
        ct = (response.headers.get('Content-Type') or '').lower()
        return len(response.content) >= 32 and 'html' not in ct
    except Exception:
        return False

def activate_account_safe(uid, password, client_ip=None, region="IND"):
    guest_url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    guest_headers = {
        "User-Agent": "GarenaMSDK/4.0.42(SM-A525F ;Android 13;en;IN;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close"
    }
    if client_ip:
        guest_headers['X-Forwarded-For'] = client_ip
        guest_headers['X-Real-IP'] = client_ip
    guest_data = {
        "uid": str(uid), "password": password,
        "response_type": "token", "client_type": "2",
        "client_secret": Config.HEX_KEY, "client_id": "100067"
    }
    try:
        resp = requests.post(guest_url, headers=guest_headers, data=guest_data, verify=False, timeout=10)
        if resp.status_code != 200:
            return False
        gjson = resp.json()
        access_token = gjson.get('access_token')
        open_id      = gjson.get('open_id')
        if not access_token or not open_id:
            return False
    except Exception:
        return False

    major_response = major_login_safe(access_token, open_id, client_ip=client_ip, region=region)
    if not major_response:
        return False

    login_data = parse_safe_major_login_response(major_response)
    if not login_data or not login_data.get('token'):
        return False

    jwt_token = login_data['token']
    region_code = "IN" if region.upper() == "IND" else region.upper()
    candidate_urls = []
    if login_data.get('url'):
        candidate_urls.append(login_data['url'].rstrip('/'))
    region_config = Config.ACTIVATION_REGIONS.get(region.upper(), Config.ACTIVATION_REGIONS['IND'])
    client_host = region_config.get('client_host', 'clientbp.ppmainecoonghj.com')
    for u in (f"https://{client_host}", "https://clientbp.ppmainecoonghj.com"):
        if u not in candidate_urls:
            candidate_urls.append(u)

    for base_url in candidate_urls:
        if get_login_data_safe(jwt_token, access_token, base_url, client_ip=client_ip, region=region_code):
            return True
    return False


ACTIVATED_COUNTER      = 0
FAILED_ACTIVATION_COUNTER = 0

_ACT_QUEUE = []
_ACT_QUEUE_LOCK = threading.Lock()
_ACT_WORKER_STARTED = False

def _bg_activation_worker():
    while not EXIT_FLAG:
        item = None
        with _ACT_QUEUE_LOCK:
            if _ACT_QUEUE:
                item = _ACT_QUEUE.pop(0)
        if item is None:
            time.sleep(0.05)
            continue
        account_data = item['data']
        uid      = account_data.get('uid', '')
        password = account_data.get('password', '')
        client_ip = account_data.get('client_ip')
        region = account_data.get('region', 'IND')
        try:
            success = activate_account_safe(uid, password, client_ip=client_ip, region=region)
        except Exception:
            success = False
        if success:
            account_data['tcp_activated'] = True
            with Config.LOCK:
                global ACTIVATED_COUNTER
                ACTIVATED_COUNTER += 1
            save_activated_account(account_data)
        else:
            with _ACT_QUEUE_LOCK:
                _ACT_QUEUE.append(item)
            time.sleep(0.1)

def _ensure_bg_activation_worker():
    global _ACT_WORKER_STARTED
    if not _ACT_WORKER_STARTED:
        _ACT_WORKER_STARTED = True
        t = threading.Thread(target=_bg_activation_worker, daemon=True)
        t.start()

def queue_activation(account_data):
    _ensure_bg_activation_worker()
    with _ACT_QUEUE_LOCK:
        _ACT_QUEUE.append({'data': account_data})

def auto_activate_account(account_data):
    global ACTIVATED_COUNTER, FAILED_ACTIVATION_COUNTER
    if not Config.AUTO_ACT:
        return False
    try:
        uid      = account_data.get('uid', '')
        password = account_data.get('password', '')
        client_ip = account_data.get('client_ip')
        region = account_data.get('region', 'IND')
        success = activate_account_safe(uid, password, client_ip=client_ip, region=region)
        with Config.LOCK:
            if success:
                ACTIVATED_COUNTER += 1
                save_activated_account(account_data)
                account_data['tcp_activated'] = True
            else:
                FAILED_ACTIVATION_COUNTER += 1
                save_failed_activation(account_data)
        return success
    except Exception:
        with Config.LOCK:
            FAILED_ACTIVATION_COUNTER += 1
        return False


def save_activated_account(account_data):
    try:
        activated_name = getattr(Config, 'CURRENT_ACTIVATED_BASE', 'activated')
        filename = os.path.join(Config.ACTIVATED_FOLDER, f"{activated_name}.json")
        aid = account_data.get('account_id', 'N/A')
        entry = {
            'uid': account_data['uid'], 'password': account_data['password'],
            'account_id': aid,
            'name': account_data['name'], 'region': account_data.get('region','UNKNOWN'),
            'activated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        with get_file_lock(filename):
            lst = safe_json_load(filename, [])
            existing = [a.get('account_id') for a in lst]
            if aid in existing:
                return True                    # already recorded
            lst.append(entry)
            return safe_json_save(filename, lst)
    except:
        return False

def save_failed_activation(account_data):
    try:
        failed_name = getattr(Config, 'CURRENT_FAILED_BASE', 'failed')
        filename = os.path.join(Config.FAILED_ACTIVATION_FOLDER, f"{failed_name}.json")
        entry = {
            'uid': account_data['uid'], 'password': account_data['password'],
            'account_id': account_data.get('account_id','N/A'),
            'name': account_data['name'], 'region': account_data.get('region','UNKNOWN'),
            'failed_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'reason': 'activation_failed'
        }
        with get_file_lock(filename):
            lst = safe_json_load(filename, [])
            lst.append(entry)
            safe_json_save(filename, lst)
    except: pass

def save_jwt_token(account_data, jwt_token, region, is_ghost=False):
    try:
        filename = (os.path.join(Config.GHOST_FOLDER, "tokens-ghost.json") if is_ghost
                    else os.path.join(Config.TOKENS_FOLDER, f"tokens-{region}.json"))
        entry = {
            'uid': account_data["uid"], 'account_id': account_data.get("account_id","N/A"),
            'jwt_token': jwt_token, 'name': account_data["name"],
            'password': account_data["password"],
            'date_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'region': "AASHISH" if is_ghost else region,
            'thread_id': account_data.get('thread_id','N/A')
        }
        with get_file_lock(filename):
            lst = safe_json_load(filename, [])
            existing = [t.get('account_id') for t in lst]
            if account_data.get("account_id","N/A") not in existing:
                lst.append(entry)
                safe_json_save(filename, lst)
                return True
        return False
    except: return False

def save_normal_account(account_data, region, is_ghost=False):
    try:
        if is_ghost:
            filename = os.path.join(Config.GHOST_ACCOUNTS_FOLDER, "ghost.json")
        else:
            json_base = getattr(Config, 'CURRENT_JSON_BASE', f'accounts-{region}')
            filename = os.path.join(Config.ACCOUNTS_FOLDER, f"{json_base}.json")
        entry = {
            'uid': account_data["uid"], 'password': account_data["password"],
            'account_id': account_data.get("account_id","N/A"), 'name': account_data["name"],
            'region': "AASHISH" if is_ghost else region,
            'date_created': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'thread_id': account_data.get('thread_id','N/A')
        }
        with get_file_lock(filename):
            lst = safe_json_load(filename, [])
            existing = [a.get('account_id') for a in lst]
            if account_data.get("account_id","N/A") not in existing:
                lst.append(entry)
                return safe_json_save(filename, lst)  # only counts if the write really landed
        return False
    except: return False

def save_rare_account(account_data, rarity_type, reason, rarity_score, is_ghost=False):
    threshold = effective_rarity_threshold()
    if rarity_score < threshold:
        return False
    try:
        region = (account_data.get('region') or 'UNKNOWN').upper()
        filename = (os.path.join(Config.GHOST_RARE_FOLDER, "rare-ghost.json") if is_ghost
                    else os.path.join(Config.RARE_ACCOUNTS_FOLDER, f"rare-{region}.json"))
        entry = {
            'uid': account_data.get("uid","N/A"), 'password': account_data.get("password",""),
            'account_id': account_data.get("account_id","N/A"), 'name': account_data.get("name","N/A"),
            'region': "AASHISH" if is_ghost else region,
            'rarity_type': rarity_type, 'rarity_score': rarity_score, 'reason': reason,
            'date_identified': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'jwt_token': account_data.get('jwt_token',''), 'thread_id': account_data.get('thread_id','N/A')
        }
        with get_file_lock(filename):
            lst = safe_json_load(filename, [])
            existing = [a.get('account_id') for a in lst]
            if account_data.get("account_id","N/A") not in existing:
                lst.append(entry)
                if not safe_json_save(filename, lst):
                    return False
                return True
        return False
    except Exception:
        return False

def save_couples_account(account1, account2, reason, is_ghost=False):
    try:
        region = account1.get('region','UNKNOWN')
        filename = (os.path.join(Config.GHOST_COUPLES_FOLDER, "couples-ghost.json") if is_ghost
                    else os.path.join(Config.COUPLES_ACCOUNTS_FOLDER, f"couples-{region}.json"))
        entry = {
            'couple_id': f"{account1.get('account_id','N/A')}_{account2.get('account_id','N/A')}",
            'account1': {'uid': account1["uid"], 'password': account1["password"],
                         'account_id': account1.get("account_id","N/A"), 'name': account1["name"],
                         'thread_id': account1.get('thread_id','N/A')},
            'account2': {'uid': account2["uid"], 'password': account2["password"],
                         'account_id': account2.get("account_id","N/A"), 'name': account2["name"],
                         'thread_id': account2.get('thread_id','N/A')},
            'reason': reason, 'region': "AASHISH" if is_ghost else region,
            'date_matched': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        with get_file_lock(filename):
            lst = safe_json_load(filename, [])
            existing = [c.get('couple_id') for c in lst]
            if entry['couple_id'] not in existing:
                lst.append(entry)
                safe_json_save(filename, lst)
                return True
        return False
    except: return False


RARE_COUNTER    = 0
COUPLES_COUNTER = 0
SUCCESS_COUNTER = 0
# Monotonic run id, bumped at the start of every generate_accounts_flow() run.
# Workers from a previous (still-alive) daemon run detect the change and exit,
# so stale threads can never touch the current run's counters.
CURRENT_GENERATION = 0

_PRINT_LOCK = threading.Lock()
_GEN_COUNT  = 0

_SPEED_LOCK   = threading.Lock()
_SPEED_TIMES  = []

def _record_speed():
    now = time.time()
    with _SPEED_LOCK:
        _SPEED_TIMES.append(now)
        while len(_SPEED_TIMES) > 50:
            _SPEED_TIMES.pop(0)

def _get_speed():
    with _SPEED_LOCK:
        if len(_SPEED_TIMES) < 2:
            return 0.0
        span = _SPEED_TIMES[-1] - _SPEED_TIMES[0]
        return (len(_SPEED_TIMES) - 1) / span if span > 0 else 0.0

_AASHISH_PALETTES = [
    ['\033[38;5;51m','\033[38;5;45m','\033[38;5;44m','\033[38;5;38m','\033[38;5;37m','\033[38;5;36m'],
    ['\033[38;5;198m','\033[38;5;197m','\033[38;5;161m','\033[38;5;129m','\033[38;5;93m','\033[38;5;57m'],
    ['\033[38;5;226m','\033[38;5;220m','\033[38;5;214m','\033[38;5;208m','\033[38;5;202m','\033[38;5;196m'],
    ['\033[38;5;154m','\033[38;5;118m','\033[38;5;82m','\033[38;5;46m','\033[38;5;40m','\033[38;5;34m'],
    ['\033[38;5;117m','\033[38;5;111m','\033[38;5;105m','\033[38;5;99m','\033[38;5;93m','\033[38;5;57m'],
    ['\033[38;5;255m','\033[38;5;252m','\033[38;5;195m','\033[38;5;159m','\033[38;5;123m','\033[38;5;87m'],
    ['\033[38;5;210m','\033[38;5;204m','\033[38;5;198m','\033[38;5;163m','\033[38;5;128m','\033[38;5;93m'],
    ['\033[38;5;50m','\033[38;5;49m','\033[38;5;43m','\033[38;5;37m','\033[38;5;30m','\033[38;5;23m'],
]

_BORDER_COLORS = [
    '\033[38;5;51m',
    '\033[38;5;129m',
    '\033[38;5;214m',
    '\033[38;5;46m',
    '\033[38;5;111m',
    '\033[38;5;87m',
    '\033[38;5;198m',
    '\033[38;5;43m',
]

_PAL_IDX = 0
_PAL_LOCK = threading.Lock()

def _next_palette():
    global _PAL_IDX
    with _PAL_LOCK:
        idx = _PAL_IDX % len(_AASHISH_PALETTES)
        _PAL_IDX += 1
    return _AASHISH_PALETTES[idx], _BORDER_COLORS[idx]

_AASHISH_ART = [
    r"#####    ###   ##   ## ##   ##   ###       ##",
    r"##  ##  ## ##  ###  ## ##  ##   ## ##      ##",
    r"##  ## ##   ## #### ## ## ##   ##   ##     ##",
    r"#####  ####### ## #### ####    #######     ##",
    r"##     ##   ## ##  ### ## ##   ##   ## ##  ##",
    r"##     ##   ## ##   ## ##  ##  ##   ## ##  ##",
    r"##     ##   ## ##   ## ##   ## ##   ##  #### ",
]

def _color_art_line(line, colors):
    n = len(colors)
    out = "\033[1m"
    for i, ch in enumerate(line):
        c = colors[i % n]
        out += c + ch
    out += "\033[0m"
    return out

def print_registration_status(count, total, name, uid, password, account_id,
                              region, is_ghost=False, api_label="OB56",
                              tcp_activated=False, jwt_token="",
                              equipped_character="", emote_equipped=False, bio_set=False,
                              safe_skip_gl=False):
    _record_speed()
    if GENERATION_SILENT:
        return

    R = "\033[0m"
    B = "\033[1m"
    palette, BDR = _next_palette()
    W = VISUAL._term_width(54)
    INNER = W - 4

    LBL   = "\033[38;5;213m"
    VAL   = "\033[38;5;255m"
    ACC   = "\033[38;5;220m"
    UID_C = "\033[38;5;117m"
    NAM   = "\033[38;5;84m"
    ACT   = "\033[38;5;84m" if tcp_activated else "\033[38;5;221m"
    PWD   = "\033[38;5;244m"
    TAG_C = "\033[38;5;51m"

    spd   = _get_speed()
    spd_s = f"{spd:.1f}/s"
    ts_s  = datetime.now().strftime("%H:%M:%S")
    act_s = "ACTIVATED" if tcp_activated else ("SAFE-OK" if (safe_skip_gl or Config.SAFE_NO_GL_MODE) else "QUEUE")
    reg_s = "GHOST" if is_ghost else region

    tags = []
    if equipped_character:
        tags.append(equipped_character)
    if emote_equipped:
        tags.append("EMOTE")
    if bio_set:
        tags.append("BIO")
    tags_s = " ".join(f"[{t}]" for t in tags) if tags else "-"

    def _row_s(key, vc, val_plain):
        label = f"{key:<9}: "
        avail = max(4, INNER - len(label))
        v = str(val_plain)
        if len(v) > avail:
            v = v[:max(1, avail - 2)] + ".."
        pad = max(0, INNER - len(label) - len(v))
        return f"{BDR}│{R} {LBL}{B}{label}{R}{vc}{v}{R}{' ' * pad} {BDR}│{R}"

    hdr_plain = f"#{count}/{total}  |  {spd_s}  |  {ts_s}"
    if len(hdr_plain) > W - 6:
        hdr_plain = hdr_plain[:max(1, W - 8)] + ".."
    rem = max(0, W - len(hdr_plain) - 5)

    lines = [
        f"{BDR}{B}╭─ {palette[0]}{hdr_plain}{R}{BDR}{B} {'─' * rem}╮{R}",
        _row_s("UID",      UID_C, str(uid)),
        _row_s("Acc ID",   ACC,   str(account_id)),
        _row_s("Name",     NAM,   str(name)),
        _row_s("Region",   VAL,   f"{reg_s}  |  {act_s}"),
    ]
    if tags:
        lines.append(_row_s("Equipped", TAG_C, tags_s))
    lines.extend([
        _row_s("Pass",     PWD,   str(password)[:10] + "******"),
        f"{BDR}{B}╰{'─' * (W - 2)}╯{R}",
    ])
    out = "\n".join(lines)
    with _PRINT_LOCK:
        try:
            sys.stdout.write(out + "\n")
            sys.stdout.flush()
        except UnicodeEncodeError:
            safe_out = out.encode('ascii', 'replace').decode()
            sys.stdout.write(safe_out + "\n")
            sys.stdout.flush()

def generate_single_account(region, total_accounts, thread_id, session, is_ghost=False, generation=None, client_ip=None, device_uuid=None):
    global SUCCESS_COUNTER, RARE_COUNTER, COUPLES_COUNTER, BIO_SET_COUNTER
    global ACTIVATED_COUNTER, FAILED_ACTIVATION_COUNTER

    if EXIT_FLAG:
        return None
    if generation is not None and generation != CURRENT_GENERATION:
        return None

    if not client_ip and Config.IP_ROTATION_ENABLED:
        try:
            client_ip = IPRotator.get_random_ip(region)
        except Exception:
            client_ip = None

    account_result = create_acc(region, session, is_ghost, client_ip=client_ip, device_uuid=device_uuid)
    if not account_result:
        return None

    account_id = account_result.get("account_id", "N/A")
    if account_id == "N/A":
        return None

    jwt_token  = account_result.get("jwt_token", "")
    api_label  = account_result.get("api_label", "OB56")
    account_result['thread_id'] = thread_id
    account_result['client_ip'] = client_ip

    # Real-time activation gate: count an account only once it is genuinely activated on
    # the server. If create_acc didn't already set tcp_activated, activate synchronously
    # with bounded retries; on failure discard it (not counted). Applies to ghost too.
    if Config.AUTO_ACT and not account_result.get("tcp_activated", False) and not account_result.get("safe_skip_gl", False):
        activated = False
        reg_code = "IN" if region.upper() == "IND" else region.upper()
        ml_url = account_result.get("ml_url")
        if jwt_token and account_result.get("access_token"):
            for u in [ml_url, "https://clientbp.ppmainecoonghj.com"]:
                if u and get_login_data_safe(jwt_token, account_result["access_token"], u, client_ip=client_ip, region=reg_code):
                    activated = True
                    account_result["tcp_activated"] = True
                    break
        for attempt in range(max(1, Config.ACTIVATION_RETRIES)):
            if activated or EXIT_FLAG or (generation is not None and generation != CURRENT_GENERATION):
                break
            try:
                activated = activate_account_safe(
                    account_result.get("uid", ""),
                    account_result.get("password", ""),
                    client_ip=client_ip,
                    region=region,
                )
            except Exception:
                activated = False
            if activated:
                account_result["tcp_activated"] = True
                break
            time.sleep(0.2 * (attempt + 1))
        if not activated:
            with Config.LOCK:
                FAILED_ACTIVATION_COUNTER += 1
            return None

    # Persist + claim atomically: SUCCESS_COUNTER advances only when the account is really
    # written to the accounts file, and the >= target guard (same lock) prevents overshoot.
    record_activation = False
    try:
        with Config.LOCK:
            if EXIT_FLAG:
                return None
            if generation is not None and generation != CURRENT_GENERATION:
                return None
            if SUCCESS_COUNTER >= total_accounts:
                return None
            if is_ghost:
                saved = save_normal_account(account_result, "GHOST", is_ghost=True)
            else:
                saved = save_normal_account(account_result, region)
            if not saved:
                return None
            SUCCESS_COUNTER += 1
            current_count = SUCCESS_COUNTER
            if account_result.get("tcp_activated", False):
                ACTIVATED_COUNTER += 1
                record_activation = True
    except Exception:
        return None

    # Best-effort post-processing: cannot change the count or crash the worker.
    try:
        if jwt_token:
            if is_ghost:
                save_jwt_token(account_result, jwt_token, "GHOST", is_ghost=True)
            else:
                save_jwt_token(account_result, jwt_token, region)

        if False and Config.AUTO_BIO and not account_result.get("bio_set"):
            pass

        if record_activation:
            save_activated_account(account_result)

        try:
            is_rare, rarity_type, rarity_reason, rarity_score = check_account_rarity(account_result)
            if is_rare:
                if save_rare_account(account_result, rarity_type, rarity_reason, rarity_score, is_ghost):
                    with Config.LOCK: RARE_COUNTER += 1
        except Exception:
            pass

        try:
            is_couple, couple_reason, partner_data = check_account_couples(account_result, thread_id)
            if is_couple and partner_data:
                if save_couples_account(account_result, partner_data, couple_reason, is_ghost):
                    with Config.LOCK: COUPLES_COUNTER += 1
        except Exception:
            pass
    except Exception:
        pass

    try:
        print_registration_status(current_count, total_accounts, account_result.get("name", ""),
                                  account_result.get("uid", ""), account_result.get("password", ""),
                                  account_id, region, is_ghost, api_label,
                                  tcp_activated=account_result.get("tcp_activated", False),
                                  jwt_token=account_result.get("jwt_token", ""),
                                  equipped_character="", emote_equipped=False, bio_set=False,
                                  safe_skip_gl=account_result.get("safe_skip_gl", False))
    except Exception:
        pass

    account_result["client_ip"] = client_ip
    account_result["device_uuid"] = device_uuid
    return {"account": account_result}

def worker(region, total_accounts, thread_id, is_ghost=False, generation=None):
    # Guard the whole body so no unexpected exception can silently kill a worker; the
    # supervisor in generate_accounts_flow respawns a replacement while the target is unmet.
    try:
        session = requests.Session()
        session.verify = False
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=8, pool_maxsize=32,
            max_retries=0
        )
        session.mount("https://", adapter)
        session.mount("http://", adapter)

        consecutive_failures = 0
        while not EXIT_FLAG:
            if generation is not None and generation != CURRENT_GENERATION:
                break
            with Config.LOCK:
                if SUCCESS_COUNTER >= total_accounts:
                    break

            try:
                result = generate_single_account(region, total_accounts, thread_id, session, is_ghost, generation)
            except Exception:
                result = None

            if result is None:
                consecutive_failures += 1
                if consecutive_failures >= 3:
                    time.sleep(0.5)
                    consecutive_failures = 0
            else:
                consecutive_failures = 0
    except Exception as e:
        _log_worker(f"worker[{thread_id}] crashed: {e}")
        return


def generate_accounts_flow():
    global SUCCESS_COUNTER, RARE_COUNTER, COUPLES_COUNTER
    global ACTIVATED_COUNTER, FAILED_ACTIVATION_COUNTER
    global EXIT_FLAG, _ACT_WORKER_STARTED, CURRENT_GENERATION

    EXIT_FLAG = False
    _ACT_WORKER_STARTED = False
    with Config.LOCK:
        CURRENT_GENERATION += 1
        my_generation = CURRENT_GENERATION

    VISUAL.show_header(Config.USER_LEVEL)
    C = VISUAL.COLORS

    print(VISUAL.create_panel(" CUSTOM ACCOUNT NAME", "Enter the name prefix to use (press Enter for AASHISH):"))
    custom_name = input(f"\n{C['primary']}{C['bold']} Account Name: {C['reset']}").strip()
    Config.CUSTOM_NAME_PREFIX = custom_name or "AASHISH"
    Config.RANDOM_NAME_MODE = False
    Config.AUTO_EQUIP_HOMER = False
    Config.AUTO_EQUIP_EMOTE = False
    Config.AUTO_BIO = False
    Config.SAFE_NO_GL_MODE = False
    Config.AUTO_ACT = True

    print(VISUAL.create_panel(" PASSWORD PREFIX", "Prefix for generated passwords — leave EMPTY for random (no fixed word):"))
    custom_pass = input(f"\n{C['secondary']}{C['bold']} Pass Prefix (optional): {C['reset']}").strip()
    Config.CUSTOM_PASS_PREFIX = custom_pass

    print(VISUAL.create_panel(" JSON FILE NAME", "Enter JSON save file name (without .json):"))
    while True:
        json_base_name = input(f"\n{C['secondary']}{C['bold']} JSON Name: {C['reset']}").strip()
        if json_base_name:
            break
        print_error("JSON name cannot be empty!")

    regions_to_show = list(Config.REGION_LANG.keys())
    region_menu = ""
    for i, region in enumerate(regions_to_show, 1):
        region_menu += f"{i}) {region}  ({Config.REGION_LANG[region]})\n"
    region_menu += f"{len(regions_to_show)+1})  GHOST Mode\n00)   BACK\n000)  EXIT"

    print(VISUAL.create_panel(" SELECT REGION", region_menu))

    while True:
        try:
            choice = input(f"\n{C['primary']}{C['bold']} Choose: {C['reset']}").strip().upper()
            if choice == "00": return
            elif choice == "000":
                print(f"\n{C['primary']}{C['bold']} Goodbye!{C['reset']}")
                sys.exit(0)
            elif choice.isdigit():
                n = int(choice)
                if 1 <= n <= len(regions_to_show):
                    selected_region = regions_to_show[n - 1]; is_ghost = False; break
                elif n == len(regions_to_show) + 1:
                    selected_region = "BR"; is_ghost = True; break
            elif choice in regions_to_show:
                selected_region = choice; is_ghost = False; break
            elif choice == "GHOST":
                selected_region = "BR"; is_ghost = True; break
            else:
                print_error("Invalid option")
        except KeyboardInterrupt:
            safe_exit()

    VISUAL.show_header(Config.USER_LEVEL)

    print(VISUAL.create_panel(" HOW MANY ACCOUNTS", "Enter the number of accounts to generate (this is a strict limit):"))
    while True:
        try:
            tc = input(f"\n{C['warning']}{C['bold']} Target Count: {C['reset']}").strip()
            if tc.isdigit() and int(tc) > 0:
                account_count = int(tc)
                break
            print_error("Enter a valid positive number!")
        except KeyboardInterrupt:
            safe_exit()

    thread_count  = min(Config.MAX_THREADS, account_count)

    region_suffix = selected_region.lower()
    Config.CURRENT_JSON_BASE = f"{json_base_name}-{region_suffix}"
    Config.CURRENT_ACTIVATED_BASE = f"{json_base_name}-{region_suffix}-activated"

    user_level_display = f"{'' if Config.USER_LEVEL=='OWNER' else '' if Config.USER_LEVEL=='ADMIN' else ''} {Config.USER_LEVEL}"
    custom_settings = (f"\n Name Prefix: {Config.CUSTOM_NAME_PREFIX}\n Pass Prefix: {Config.CUSTOM_PASS_PREFIX or '(random)'}\n Rarity Threshold: {Config.CUSTOM_RARITY_THRESHOLD}"
                       if Config.USER_LEVEL in ["ADMIN","OWNER"] else "")
    ip_status = "ON" if Config.IP_ROTATION_ENABLED else "OFF"

    config_text = f""" Target    : {account_count}
 Threads   : {thread_count}
 APIs      : {API_COUNT}
 Auto-Act  : {'ON' if Config.AUTO_ACT else 'OFF'}
 Region    : {'GHOST' if is_ghost else selected_region}
 Level     : {user_level_display}
 Retries   : {Config.MAX_RETRIES}
 IP Rotate : {ip_status}
 Version   : {Config.RELEASE_VERSION} ({Config.CLIENT_VERSION})
 Acc Name  : {Config.CUSTOM_NAME_PREFIX}
 JSON File : {Config.CURRENT_JSON_BASE}.json
 Activated : {Config.CURRENT_ACTIVATED_BASE}.json{custom_settings}"""

    print(VISUAL.create_panel(" GENERATION CONFIG", config_text))
    print(f"\n{C['warning']} Starting...{C['reset']}")

    with Config.LOCK:
        SUCCESS_COUNTER = RARE_COUNTER = COUPLES_COUNTER = 0
        ACTIVATED_COUNTER = FAILED_ACTIVATION_COUNTER = BIO_SET_COUNTER = 0
    start_time = time.time()
    threads = []

    global GENERATION_SILENT
    GENERATION_SILENT = True

    try:
        threading.stack_size(Config.THREAD_STACK_SIZE)
    except (ValueError, RuntimeError):
        pass

    print(f"\n{C['primary']}{C['bold']} Launching {thread_count} threads (ceiling: {Config.MAX_THREADS})...{C['reset']}\n")

    pool_size = thread_count      # workers we try to keep alive
    next_thread_id = 0
    respawned = 0

    def _spawn_worker():
        nonlocal next_thread_id
        next_thread_id += 1
        t = threading.Thread(
            target=worker,
            args=(selected_region, account_count, next_thread_id, is_ghost, my_generation),
            daemon=True
        )
        t.name = f"gen-worker-{next_thread_id}"
        t.start()
        return t

    # Initial pool; a failed start yields a smaller pool instead of dropping the rest.
    for _ in range(pool_size):
        if EXIT_FLAG:
            break
        try:
            threads.append(_spawn_worker())
        except (RuntimeError, MemoryError, OSError) as e:
            _log_worker(f"initial thread start failed ({e}); continuing with a smaller pool")
            time.sleep(0.05)

    pool_size = max(1, len(threads))
    thread_count = len(threads)

    # Supervisor: keep ~pool_size workers alive (respawning any that die) until the target
    # is met. SUCCESS_COUNTER only advances on a verified save, so reaching it means the
    # accounts are genuinely on disk.
    try:
        while True:
            with Config.LOCK:
                done = SUCCESS_COUNTER >= account_count
            if done or EXIT_FLAG:
                break

            alive = [t for t in threads if t.is_alive()]
            dead = len(threads) - len(alive)
            if dead:
                respawned += dead
                _log_worker(f"{dead} worker(s) died unexpectedly; respawning replacements")
            threads = alive

            while len(threads) < pool_size:
                try:
                    threads.append(_spawn_worker())
                except (RuntimeError, MemoryError, OSError) as e:
                    _log_worker(f"respawn failed ({e}); retrying next cycle")
                    time.sleep(0.2)
                    break

            time.sleep(0.5)
    except KeyboardInterrupt:
        EXIT_FLAG = True

    # Join in-flight workers so none is cut off mid-write (daemon threads aren't killed).
    for t in threads:
        t.join(timeout=0.5)
    deadline = time.time() + 15
    while time.time() < deadline and any(t.is_alive() for t in threads):
        time.sleep(0.5)

    GENERATION_SILENT = False
    elapsed = time.time() - start_time
    final_stats = f""" Generated : {SUCCESS_COUNTER}/{account_count}
 Threads   : {thread_count}
 Respawns  : {respawned}
 Rare      : {RARE_COUNTER}
 Couples   : {COUPLES_COUNTER}
 Activated : {ACTIVATED_COUNTER}
  Time     : {elapsed:.2f}s
 Speed     : {SUCCESS_COUNTER/elapsed:.2f} acc/s
 Attempts  : {Config.ATTEMPTS}
 Level     : {Config.USER_LEVEL}"""
    print(VISUAL.create_panel(" GENERATION COMPLETE!", final_stats))
    if Config.AUTO_ACT and not Config.SAFE_NO_GL_MODE and ACTIVATED_COUNTER < SUCCESS_COUNTER:
        print(f"\n{C['error']}{C['bold']} WARNING: {SUCCESS_COUNTER - ACTIVATED_COUNTER} account(s) counted but NOT genuinely activated!{C['reset']}")
    elif Config.AUTO_ACT and SUCCESS_COUNTER > 0:
        print(f"\n{C['success']}{C['bold']} Verified: all {SUCCESS_COUNTER} generated accounts are genuinely server-activated.{C['reset']}")
    input(f"\n{C['warning']}{C['bold']}⏎ Press Enter to continue...{C['reset']}")

def admin_panel():
    if Config.USER_LEVEL == "USER":
        print_error("Access Denied! Admin/Owner only.")
        time.sleep(2); return
    while True:
        VISUAL.show_header(Config.USER_LEVEL)
        credits = CreditEditor.load_credits()
        C = VISUAL.COLORS
        admin_menu = f""" ULTIMATE ADMIN CONTROL PANEL
--------------------------------------------------
 Level   : {Config.USER_LEVEL}
 APIs    : {API_COUNT}

 CREDIT MANAGEMENT:
1)   Edit Primary Credit     (now: {credits['primary_credit']})
2)  Edit Telegram Handles   (now: {credits['telegram1']}, {credits['telegram2']})
3)  Edit GitHub Link        (now: {credits['github']})
4)  Edit Banner Text        (now: {credits['banner_text'][:25]}...)
5)  Edit Bio Text           (now: {credits['bio_text'][:25]}...)
6)  Save Credit Changes
7)  Restore Default Credits

⚙️ GENERATION SETTINGS:
8)   Name Prefix      (now: {Config.CUSTOM_NAME_PREFIX})
9)   Pass Prefix      (now: {Config.CUSTOM_PASS_PREFIX})
10)  Rarity Threshold (now: {Config.CUSTOM_RARITY_THRESHOLD})
11)  Custom Target    (now: {Config.CUSTOM_TARGET})
12)  Max Threads      (now: {Config.MAX_THREADS})
13)  Max Retries      (now: {Config.MAX_RETRIES})
14)  IP Rotation      (now: {'ON' if Config.IP_ROTATION_ENABLED else 'OFF'})

 SYSTEM CONTROLS:
15)  API Statistics
16) ️  Clear All Data
17)  Backup System
18)  Reset Counters
19)  Toggle Debug
27)  Toggle Random Name Mode (now: {'ON' if Config.RANDOM_NAME_MODE else 'OFF'})
20)   Back"""
        if Config.USER_LEVEL == "OWNER":
            admin_menu += "\n\n OWNER EXCLUSIVE:\n21)  Force Generation Mode\n22)  Bypass Rate Limits\n23)  Custom API Priority"
        print(VISUAL.create_panel(" ADMIN CONTROL", admin_menu, color='admin'))
        choice = input(f"\n{C['admin']}{C['bold']} Option: {C['reset']}").strip()

        if choice == "1":
            nc = input(f"{C['info']}New primary credit: {C['reset']}")
            credits['primary_credit'] = nc; CreditEditor.save_credits(credits)
            print_success("Updated!")
        elif choice == "2":
            t1 = input(f"{C['info']}Telegram 1: {C['reset']}")
            t2 = input(f"{C['info']}Telegram 2: {C['reset']}")
            credits['telegram1'] = t1; credits['telegram2'] = t2
            CreditEditor.save_credits(credits); print_success("Updated!")
        elif choice == "3":
            ng = input(f"{C['info']}GitHub URL: {C['reset']}")
            credits['github'] = ng; CreditEditor.save_credits(credits)
            print_success("Updated!")
        elif choice == "4":
            nb = input(f"{C['info']}Banner text: {C['reset']}")
            credits['banner_text'] = nb; CreditEditor.save_credits(credits)
            print_success("Updated!")
        elif choice == "5":
            nbio = input(f"{C['info']}Bio text: {C['reset']}")
            credits['bio_text'] = nbio; Config.BIO_TEXT = nbio
            CreditEditor.save_credits(credits); print_success("Updated!")
        elif choice == "6":
            CreditEditor.save_credits(credits); print_success("Saved!")
        elif choice == "7":
            d = {"primary_credit":"Made with love by Princess for AASHISH","github":"https://github.com/AASHISH",
                 "telegram1":"@AASHISH","telegram2":"@nexcloud_in","display_name":"AASHISH",
                 "banner_text":" POWERED BY AASHISH ",
                 "footer_text":" Made with love by Princess for AASHISH",
                 "bio_text":"[FF69B4]Made with love by Princess for AASHISH"}
            CreditEditor.save_credits(d); Config.BIO_TEXT = d['bio_text']
            print_success("Defaults restored!"); time.sleep(1)
        elif choice == "8":
            Config.CUSTOM_NAME_PREFIX = input(f"{C['info']}Name prefix: {C['reset']}")
            print_success(f"Set: {Config.CUSTOM_NAME_PREFIX}"); time.sleep(1)
        elif choice == "9":
            Config.CUSTOM_PASS_PREFIX = input(f"{C['info']}Pass prefix: {C['reset']}")
            print_success(f"Set: {Config.CUSTOM_PASS_PREFIX}"); time.sleep(1)
        elif choice == "10":
            try:
                n = int(input(f"{C['info']}Rarity threshold (1-10): {C['reset']}"))
                if 1 <= n <= 10: Config.CUSTOM_RARITY_THRESHOLD = n; print_success(f"Set: {n}")
                else: print_error("Must be 1–10")
            except: print_error("Invalid input")
        elif choice == "11":
            try: Config.CUSTOM_TARGET = int(input(f"{C['info']}Target: {C['reset']}")); print_success(f"Set: {Config.CUSTOM_TARGET}")
            except: print_error("Invalid")
        elif choice == "12":
            try:
                n = int(input(f"{C['info']}Threads (1-{Config.MAX_THREAD_CEILING}): {C['reset']}"))
                if 1 <= n <= Config.MAX_THREAD_CEILING: Config.MAX_THREADS = n; print_success(f"Set: {n}")
                else: print_error(f"Must be 1–{Config.MAX_THREAD_CEILING}")
            except: print_error("Invalid")
        elif choice == "13":
            try:
                n = int(input(f"{C['info']}Retries (1-20): {C['reset']}"))
                if 1 <= n <= 20: Config.MAX_RETRIES = n; print_success(f"Set: {n}")
                else: print_error("Must be 1–20")
            except: print_error("Invalid")
        elif choice == "14":
            Config.IP_ROTATION_ENABLED = not Config.IP_ROTATION_ENABLED
            print_success(f"IP Rotation: {'ON' if Config.IP_ROTATION_ENABLED else 'OFF'}")
        elif choice == "15":
            sr = (SUCCESS_COUNTER / Config.ATTEMPTS * 100) if Config.ATTEMPTS > 0 else 0
            st = f"Total: {Config.ATTEMPTS} | OK: {SUCCESS_COUNTER} | Failed: {Config.ATTEMPTS-SUCCESS_COUNTER} | Rate: {sr:.1f}% | APIs: {API_COUNT}"
            print(VISUAL.create_panel(" API STATS", st))
            input(f"\n{C['warning']}⏎ Press Enter...{C['reset']}")
        elif choice == "16":
            if input(f"{C['error']}Type CONFIRM to clear ALL data: {C['reset']}") == "CONFIRM":
                shutil.rmtree(Config.BASE_FOLDER)
                Config.create_folders()
                print_success("Cleared!")
            time.sleep(2)
        elif choice == "17":
            bp = CreditEditor.backup_current_file()
            print_success(f"Backup: {bp}") if bp else print_error("Backup failed")
        elif choice == "18":
            Config.SUCCESS = Config.RARE = Config.COUPLES = Config.ACTIVATED = Config.FAILED = Config.BIO = Config.ATTEMPTS = 0
            print_success("Counters reset!")
        elif choice == "20":
            break
        elif choice == "21" and Config.USER_LEVEL == "OWNER":
            Config.FORCE_GENERATION = not Config.FORCE_GENERATION
            print_success(f"Force Gen: {Config.FORCE_GENERATION}")
        elif choice == "22" and Config.USER_LEVEL == "OWNER":
            Config.BYPASS_RATE_LIMIT = not Config.BYPASS_RATE_LIMIT
            print_success(f"Bypass RL: {Config.BYPASS_RATE_LIMIT}")
        elif choice == "23" and Config.USER_LEVEL == "OWNER":
            Config.CUSTOM_API_PRIORITY = not Config.CUSTOM_API_PRIORITY
            print_success(f"API Priority: {Config.CUSTOM_API_PRIORITY}")
        elif choice == "27":
            Config.RANDOM_NAME_MODE = not Config.RANDOM_NAME_MODE
            print_success(f"Random Name Mode: {'ON' if Config.RANDOM_NAME_MODE else 'OFF'}")
            time.sleep(1)
        else:
            print_error("Invalid option or insufficient privileges")

def view_saved_accounts():
    VISUAL.show_header(Config.USER_LEVEL)
    folders = [Config.ACCOUNTS_FOLDER, Config.ACTIVATED_FOLDER,
               Config.RARE_ACCOUNTS_FOLDER, Config.COUPLES_ACCOUNTS_FOLDER]
    total = 0; results = ""
    for folder in folders:
        if os.path.exists(folder):
            for file in [f for f in os.listdir(folder) if f.endswith('.json')]:
                filepath = os.path.join(folder, file)
                try:
                    data = safe_json_load(filepath, [])
                    results += f" {os.path.basename(folder)}/{file}: {len(data)} accounts\n"
                    total += len(data)
                except: pass
    results += f"\n TOTAL: {total} accounts"
    print(VISUAL.create_panel(" SAVED ACCOUNTS", results))
    input(f"\n{VISUAL.COLORS['warning']}{VISUAL.COLORS['bold']}⏎ Press Enter...{VISUAL.COLORS['reset']}")

def show_stats():
    VISUAL.show_header(Config.USER_LEVEL)
    sr = (SUCCESS_COUNTER / Config.ATTEMPTS * 100) if Config.ATTEMPTS > 0 else 0
    stats = f"""SESSION STATISTICS
----------------------------------
 Generated  : {SUCCESS_COUNTER}
 Rare       : {RARE_COUNTER}
 Couples    : {COUPLES_COUNTER}
 Activated  : {ACTIVATED_COUNTER}
 Failed     : {FAILED_ACTIVATION_COUNTER}
 Attempts   : {Config.ATTEMPTS}

PERFORMANCE
----------------------------------
 Total APIs : {API_COUNT}
 Success    : {sr:.1f}%
 Level      : {Config.USER_LEVEL}
 Retries    : {Config.MAX_RETRIES}
 Threads    : {Config.MAX_THREADS}
 IP Rotate  : {'ON' if Config.IP_ROTATION_ENABLED else 'OFF'}"""
    if Config.USER_LEVEL in ["ADMIN","OWNER"]:
        stats += f"\n Name Prefix: {Config.CUSTOM_NAME_PREFIX}\n Pass Prefix: {Config.CUSTOM_PASS_PREFIX}"
    print(VISUAL.create_panel(" STATISTICS", stats))
    input(f"\n{VISUAL.COLORS['warning']}{VISUAL.COLORS['bold']}⏎ Press Enter...{VISUAL.COLORS['reset']}")

def about():
    VISUAL.show_header(Config.USER_LEVEL)
    credits = CreditEditor.load_credits()
    about_text = f""" {credits['display_name']} ULTIMATE GENERATOR v13.0
 Created by : {credits['primary_credit']}
 Telegram   : {credits['telegram1']}, {credits['telegram2']}
 GitHub     : {credits['github']}

 FEATURES:
• {API_COUNT} Working APIs (OB56 updated)
• New /api/v2/ JSON endpoints
• Protobuf-based MajorLogin
• ppmainecoonghj.com host (OB56)
• ULTIMATE ADMIN CONTROL PANEL
• 3 Access Levels USER / ADMIN / OWNER
• Auto Activation . Rare Finder . Couples
• Multi-threading . Real-time statistics . Dark Gold UI
•  DYNAMIC IP ROTATION (per region)

 ACCESS LEVELS:
• USER  — Basic access
• ADMIN — Full control + credit editing
• OWNER — Ultimate + exclusive features

 DO NOT REMOVE CREDITS
 Protected by AASHISH
 Made with love by Princess for AASHISH"""
    print(VISUAL.create_panel("ℹ️  ABOUT", about_text))
    input(f"\n{VISUAL.COLORS['warning']}{VISUAL.COLORS['bold']}⏎ Press Enter...{VISUAL.COLORS['reset']}")

def _verify_admin_password():
    """Prompt for admin panel password. Returns True if correct."""
    C = VISUAL.COLORS
    pwd = getpass.getpass(f"\n{C['admin']}{C['bold']} Admin Password: {C['reset']}")
    if pwd == Config.ADMIN_PANEL_PASSWORD:
        print_success("Access granted!")
        time.sleep(0.6)
        return True
    print_error("Wrong password! Access denied.")
    time.sleep(1.5)
    return False

def show_features_panel():
    """Line-by-line interactive viewer of every generator feature & quick toggles."""
    C = VISUAL.COLORS
    G = C['success']; Y = C['warning']; P = C['primary']; S = C['secondary']; D = C['dim']; R = C['reset']
    def _tag(flag, extra=""):
        st = f"{G}ON{R}" if flag else f"{C['error']}OFF{R}"
        return f"[{st}{(' ' + extra) if extra else ''}]"

    while True:
        VISUAL.show_header(Config.USER_LEVEL)
        feat_lines = [
            f"{P}01.{R} Guest Generator    : {S}14 Regions ({Config.RELEASE_VERSION}){R}",
            f"{P}02.{R} Auto Version Sync  : {G}ON{R} ({Config.CLIENT_VERSION})",
            f"{P}03.{R} Auto Activation    : {_tag(Config.AUTO_ACT)} GetLoginData",
            f"{P}04.{R} Random Name Mode   : {_tag(Config.RANDOM_NAME_MODE)} API+Styled",
            f"{P}05.{R} Custom Name Prefix : {S}{Config.CUSTOM_NAME_PREFIX}{R}",
            f"{P}06.{R} Custom Pass Prefix : {S}{Config.CUSTOM_PASS_PREFIX or '(random)'}{R}",
            f"{P}07.{R} Rare ID Finder     : {G}ON{R} (Min Score: {Config.CUSTOM_RARITY_THRESHOLD})",
            f"{P}08.{R} Couple ID Matcher  : {G}ON{R} (Auto Pair)",
            f"{P}09.{R} Ghost Mode         : {G}ON{R} (BR / Silent)",
            f"{P}10.{R} IP & 429 Cooldown  : {_tag(Config.IP_ROTATION_ENABLED)} Anti-Ban",
            f"{P}11.{R} Multi-Thread Turbo : {S}Max {Config.MAX_THREADS} threads{R}",
            f"{P}12.{R} REST API Server    : {G}READY{R} (api.py :5000)",
        ]
        print(VISUAL.create_panel("ALL FEATURES (LINE BY LINE)", "\n".join(feat_lines), color='secondary'))

        toggles = (
            f"{Y}[R]{R} Toggle Random Name   "
            f"{D}[Enter/0] Back to Menu{R}"
        )
        print(VISUAL.create_panel("QUICK TOGGLES", toggles, color='warning'))
        cmd = input(f"\n {P}{C['bold']}Action (Enter = Back): {R}").strip().upper()
        if not cmd or cmd == "0":
            break
        elif cmd == "R":
            Config.RANDOM_NAME_MODE = not Config.RANDOM_NAME_MODE

def main_menu():
    Config.create_folders()
    while True:
        VISUAL.show_header(Config.USER_LEVEL)
        C = VISUAL.COLORS
        menu = (
            f"{C['primary']}1){C['reset']} Generate Accounts\n"
            f"{C['secondary']}2){C['reset']} All Features (Line by Line)\n"
            f"{C['info']}3){C['reset']} View Saved Accounts\n"
            f"{C['success']}4){C['reset']} Live Statistics\n"
            f"{C['warning']}5){C['reset']} About & Credits"
        )
        if Config.USER_LEVEL in ["ADMIN", "OWNER"]:
            menu += f"\n{C['admin']}6){C['reset']} Admin Control Panel\n{C['error']}0){C['reset']} Exit"
        else:
            menu += f"\n{C['error']}0){C['reset']} Exit"
        print(VISUAL.create_panel("MAIN MENU", menu, color='primary'))
        choice = input(f"\n {C['primary']}{C['bold']}Choose: {C['reset']}").strip()
        if choice == "1":   generate_accounts_flow()
        elif choice == "2": show_features_panel()
        elif choice == "3": view_saved_accounts()
        elif choice == "4": show_stats()
        elif choice == "5": about()
        elif choice == "6" and Config.USER_LEVEL in ["ADMIN", "OWNER"]:
            if _verify_admin_password():
                admin_panel()
        elif choice == "0":
            print(f"\n {C['primary']}{C['bold']}Goodbye AASHISH ji!{C['reset']}")
            sys.exit(0)
        else:
            print_error("Invalid option")
            time.sleep(0.8)


def _parse_ver_tuple(v):
    try:
        return tuple(int(x) for x in str(v).strip().split('.'))
    except Exception:
        return (0,)

def refresh_live_game_version(force=False):
    """Fetch Play Store Free Fire version (cached daily) and sync OB ReleaseVersion + login host via ver.php."""
    cache_path = os.path.join(Config.CONFIG_FOLDER, "version_cache.json")
    today = datetime.now().strftime("%Y-%m-%d")
    current_hour = datetime.now().hour
    cached = {}
    try:
        if os.path.exists(cache_path):
            with open(cache_path, "r", encoding="utf-8") as f:
                cached = json.load(f) or {}
    except Exception:
        cached = {}

    need_refresh = force or not cached.get("release_version")
    if not need_refresh and cached.get("date") != today and current_hour >= 11:
        need_refresh = True

    if not need_refresh:
        if cached.get("client_version") and _parse_ver_tuple(cached["client_version"]) > _parse_ver_tuple(Config.CLIENT_VERSION):
            Config.CLIENT_VERSION = cached["client_version"]
        if cached.get("release_version"):
            Config.RELEASE_VERSION = cached["release_version"]
        if cached.get("login_host"):
            h = cached["login_host"]
            Config.LOGIN_HOST = h
            Config.MAJOR_REGISTER_URL = f"https://{h}/MajorRegister"
            Config.MAJOR_LOGIN_URL    = f"https://{h}/MajorLogin"
            Config.CHOOSE_REGION_URL  = f"https://{h}/ChooseRegion"
            Config.CHOOSE_NEWBIE_URL  = f"https://{h}/ChooseNewbieChoice"
        return cached

    play_ver = cached.get("play_version")
    try:
        from google_play_scraper import app as _gp_app
        res = _gp_app('com.dts.freefireth', lang='fr', country='fr')
        if res and res.get('version'):
            play_ver = str(res['version']).strip()
    except Exception:
        pass

    eff_ver = Config.CLIENT_VERSION
    rel_ver = Config.RELEASE_VERSION
    login_host = Config.LOGIN_HOST
    try:
        ver_url = (
            f"https://version.ggwhitehawk.com/live/ver.php"
            f"?version={play_ver or eff_ver}"
            f"&lang=ar&device=android&channel=android&appstore=googleplay&region=ME"
            f"&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
            f"&device_name=google%20G011A&device_CPU=ARMv7%20VFPv3%20NEON%20VMH"
            f"&device_GPU=Adreno%20(TM)%20640&device_mem=1993"
        )
        r_ver = requests.get(ver_url, verify=False, timeout=5)
        if r_ver.status_code == 200:
            rv = r_ver.json()
            if rv.get("latest_release_version"):
                rel_ver = str(rv["latest_release_version"]).strip()
                Config.RELEASE_VERSION = rel_ver
            if rv.get("remote_version") and _parse_ver_tuple(str(rv["remote_version"])) > _parse_ver_tuple(Config.CLIENT_VERSION):
                Config.CLIENT_VERSION = str(rv["remote_version"]).strip()
            elif play_ver and _parse_ver_tuple(play_ver) > _parse_ver_tuple(Config.CLIENT_VERSION):
                Config.CLIENT_VERSION = play_ver
            if rv.get("server_url"):
                su = str(rv["server_url"]).strip().rstrip("/")
                h = su.replace("https://", "").replace("http://", "").split("/")[0]
                if h:
                    login_host = h
                    Config.LOGIN_HOST = h
                    Config.MAJOR_REGISTER_URL = f"https://{h}/MajorRegister"
                    Config.MAJOR_LOGIN_URL    = f"https://{h}/MajorLogin"
                    Config.CHOOSE_REGION_URL  = f"https://{h}/ChooseRegion"
                    Config.CHOOSE_NEWBIE_URL  = f"https://{h}/ChooseNewbieChoice"
    except Exception:
        pass

    out = {
        "date": today,
        "play_version": play_ver or eff_ver,
        "client_version": Config.CLIENT_VERSION,
        "release_version": rel_ver,
        "login_host": login_host,
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    try:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        with open(cache_path, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
    except Exception:
        pass
    return out



# ==================== WEB SYSTEM COMPATIBILITY LAYER ====================
# Bridges the AASHISH guest generator flow above with AYT BR RANK GLORY (app.py).
ACCOUNTS_FILE = os.path.join(Config.CURRENT_DIR, "accounts.json")
DEVICES_FILE = os.path.join(Config.CURRENT_DIR, "devices.json")
_WEB_FILE_LOCK = threading.Lock()


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def canonical_region(region: str) -> str:
    reg = str(region or "BD").strip().upper()
    if reg == "EU":
        return "EUROPE"
    return reg or "BD"


def registration_lang(region: str) -> str:
    return Config.REGION_LANG.get(canonical_region(region), "en")


def _sample_ips_from_cidrs(cidr_list, count=8, seed=42):
    rng = random.Random(seed)
    out = []
    for cidr in cidr_list:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            a, b = int(net.network_address) + 1, int(net.broadcast_address) - 1
            if b < a:
                a, b = int(net.network_address), int(net.broadcast_address)
            for _ in range(max(1, count // len(cidr_list))):
                out.append(str(ipaddress.IPv4Address(rng.randint(a, b))))
        except Exception:
            continue
    return out


REGIONAL_IPS = {
    reg: _sample_ips_from_cidrs(cidrs)
    for reg, cidrs in IPRotator.REGION_IP_CIDRS.items()
}
for _alias, _src in (("EUROPE", "EU"), ("RU", "CIS"), ("US", "NA"), ("LK", "BD")):
    REGIONAL_IPS.setdefault(_alias, list(REGIONAL_IPS.get(_src, REGIONAL_IPS["BD"])))
REGIONAL_IPS.setdefault("BD", ["103.145.210.140", "103.191.178.178", "103.205.180.12"])


def _save_device_entry(uid_key: str, device_uuid: str, client_ip: str, region: str = "BD") -> None:
    reg_u = canonical_region(region)
    if reg_u == "IND":
        model = "samsung SM-A155F"
        os_info = "Android OS 14 / API-34 (UP1A.231005.007/E156BXXS6AYD4)"
        gpu_r = "Mali-G57 MC2"
        gpu_v = "OpenGL ES 3.2 v1.r38p1"
    else:
        model = "samsung SM-E135F"
        os_info = "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)"
        gpu_r = "Mali-G52"
        gpu_v = "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8"
    with _WEB_FILE_LOCK:
        try:
            devs = {}
            if os.path.exists(DEVICES_FILE):
                with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                    d = json.load(f)
                    if isinstance(d, dict):
                        devs = d
            devs[str(uid_key)] = {
                "unique_device_id": f"Google|{str(device_uuid).replace('Google|', '')}",
                "client_ip": client_ip or random.choice(REGIONAL_IPS.get(reg_u, REGIONAL_IPS["BD"])),
                "brand": "samsung",
                "model": model,
                "gpu_renderer": gpu_r,
                "gpu_version": gpu_v,
                "system_software": os_info,
            }
            tmp = DEVICES_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(devs, f, indent=2)
            os.replace(tmp, DEVICES_FILE)
        except Exception:
            pass


def _save_account_record(data: Dict[str, Any], output_filename: Optional[str] = None) -> None:
    """Write/refresh the enriched account record in accounts.json (used by app.py & br_engine.py)."""
    filename = output_filename or ACCOUNTS_FILE
    with _WEB_FILE_LOCK:
        existing = []
        if os.path.exists(filename):
            try:
                with open(filename, "r", encoding="utf-8") as f:
                    c = json.load(f)
                    if isinstance(c, list):
                        existing = c
            except Exception:
                existing = []
        for i, acc in enumerate(existing):
            if str(acc.get("uid")) == str(data.get("uid")):
                existing[i] = data
                break
        else:
            existing.append(data)
        try:
            tmp = filename + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(existing, f, indent=2)
            os.replace(tmp, filename)
        except Exception:
            pass


def _normalize_server_url(url: Optional[str], region: str) -> str:
    reg = canonical_region(region)
    u = str(url or "").strip().rstrip("/")
    if reg == "IND":
        if not u or "client.ind.freefiremobile.com" in u or "ppmainecoonghj.com" in u:
            return "https://clientbp.freefireind.in"
    elif reg in ("BR", "US", "NA", "SAC"):
        if not u or "ppmainecoonghj.com" in u:
            return "https://client.us.freefiremobile.com"
    return u or "https://clientbp.ppmainecoonghj.com"


def _key_hex(v) -> str:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, str):
        if len(v) == 16:
            return v.encode("latin1").hex()
        return v
    return ""


def _build_payload_dict(open_id, access_token, client_ip=None, region="BD",
                        device_uuid=None, is_get_login=False,
                        lang_code=None, game_version=None, client_version_code=None):
    reg_u = canonical_region(region)
    region_code = "IN" if reg_u == "IND" else ("RU" if reg_u == "CIS" else ("EUROPE" if reg_u == "EUROPE" else reg_u))
    d = _build_ob56_login_dict(open_id, access_token, client_ip=client_ip,
                               region=region_code, device_uuid=device_uuid,
                               is_get_login=is_get_login)
    if lang_code:
        d[21] = str(lang_code)
    if game_version:
        d[7] = str(game_version)
    if client_version_code:
        d[83] = str(client_version_code).encode() if isinstance(d.get(83), bytes) else str(client_version_code)
    return d


def build_login_and_data_payloads(
    access_token: str, open_id: str, platform: Any, game_version: str,
    lang_code: str = "en", region: str = "BD", client_ip: Optional[str] = None,
    device_id: Optional[str] = None, device_profile: Optional[Dict[str, Any]] = None,
    client_version_code: Optional[str] = None,
):
    """OB56 encrypted MajorLogin + GetLoginData payloads built with the AASHISH flow."""
    if not client_ip or client_ip == "direct":
        client_ip = IPRotator.get_random_ip(region)
    dev_uid = str(device_id or _rand_uuid()).replace("Google|", "")

    def _encrypt(is_get_login: bool) -> bytes:
        d = _build_payload_dict(open_id, access_token, client_ip=client_ip, region=region,
                                device_uuid=dev_uid, is_get_login=is_get_login,
                                lang_code=lang_code, game_version=game_version,
                                client_version_code=client_version_code)
        proto_bytes = bytes(run_async(CrEaTe_ProTo(d)))
        cipher = AES.new(b'4>!?DMF*4U+:T$.4', AES.MODE_CBC, b'tru1*eN!tIC.b}j~')
        return cipher.encrypt(pad(proto_bytes, AES.block_size))

    return _encrypt(False), _encrypt(True)


def _enrich_web_record(account_result: Dict[str, Any], region: str,
                       device_uuid: str = None, client_ip: str = None) -> Dict[str, Any]:
    eff_region = canonical_region(region)
    func_addrs = account_result.get("functional_addrs")
    info_addrs = account_result.get("informational_addrs")
    if eff_region != "IND":
        func_addrs = func_addrs or "202.81.106.94:39699"
        info_addrs = info_addrs or "202.81.106.13:39801"
    return {
        "uid": str(account_result["uid"]),
        "password": account_result["password"],
        "account_id": str(account_result.get("account_id") or ""),
        "name": account_result.get("name", ""),
        "region": eff_region,
        "date_created": now_str(),
        "jwt_token": account_result.get("jwt_token", ""),
        "access_token": account_result.get("access_token", ""),
        "open_id": account_result.get("open_id", ""),
        "platform": str(account_result.get("platform", 4)),
        "server_url": _normalize_server_url(account_result.get("ml_url"), eff_region),
        "functional_addrs": func_addrs or "",
        "informational_addrs": info_addrs or "",
        "server_time": int(account_result.get("ml_timestamp") or time.time()),
        "aes_ak": _key_hex(account_result.get("ml_key")),
        "iv_i": _key_hex(account_result.get("ml_iv")),
        "release_version": Config.RELEASE_VERSION,
        "client_version": Config.CLIENT_VERSION,
        "client_version_code": "2019121489",
        "activation": True,
        "activated": True,
        "status": "ACTIVE",
        "level": 2,
        "exp": 48,
        "locked_region": account_result.get("locked_region", ""),
        "tcp_activated": bool(account_result.get("tcp_activated")),
        "device_uuid": device_uuid,
        "client_ip": client_ip,
    }


class AccountGenerator:
    """Web adapter for the AASHISH guest generator flow."""

    @classmethod
    def create_one(cls, region: str = "BD", prefix: str = None,
                   session: Optional[requests.Session] = None,
                   custom_password: Optional[str] = None,
                   output_filename: Optional[str] = None,
                   active_mode: bool = True, callback=None,
                   thread_id: int = 1, generation: int = None,
                   total_accounts: int = 1):
        # Account name is always AASHISH (prefix from the dashboard is a password tag).
        Config.CUSTOM_NAME_PREFIX = "AASHISH"
        Config.RANDOM_NAME_MODE = False
        Config.AUTO_ACT = True if active_mode else False
        Config.SAFE_NO_GL_MODE = False
        Config.CURRENT_JSON_BASE = f"aashish-{canonical_region(region).lower()}"
        Config.CURRENT_ACTIVATED_BASE = f"aashish-{canonical_region(region).lower()}-activated"
        if int(total_accounts) <= 1 and generation is None:
            with Config.LOCK:
                SUCCESS_COUNTER = 0

        sess = session or requests.Session()
        sess.verify = False
        adapter = getattr(requests.adapters, "HTTPAdapter", None)
        if adapter and not getattr(sess, "_aashish_adapter", False):
            try:
                a = adapter(pool_connections=8, pool_maxsize=32, max_retries=0)
                sess.mount("https://", a)
                sess.mount("http://", a)
                sess._aashish_adapter = True
            except Exception:
                pass

        client_ip = None
        if Config.IP_ROTATION_ENABLED:
            try:
                client_ip = IPRotator.get_random_ip(region)
            except Exception:
                client_ip = None
        device_uuid = _rand_uuid()
        res = generate_single_account(
            region, max(1, int(total_accounts)), thread_id, sess, is_ghost=False,
            generation=generation, client_ip=client_ip, device_uuid=device_uuid
        )
        if not res or not isinstance(res, dict) or "account" not in res:
            return None
        account_result = res["account"]
        try:
            _save_device_entry(account_result["uid"], device_uuid,
                               account_result.get("client_ip") or client_ip, region)
        except Exception:
            pass
        record = _enrich_web_record(account_result, region, device_uuid,
                                    account_result.get("client_ip") or client_ip)
        if custom_password:
            record["password"] = custom_password
        _save_account_record(record, output_filename)
        return record

    @classmethod
    def generate_batch(
        cls,
        count: int = 4,
        region: str = "BD",
        prefix: str = "AASHISH",
        active_mode: bool = True,
        callback=None,
    ) -> List[Dict[str, Any]]:
        """Generate `count` active guest accounts with the exact AASHISH main.py flow."""
        global EXIT_FLAG, SUCCESS_COUNTER, CURRENT_GENERATION, GENERATION_SILENT
        EXIT_FLAG = False
        with Config.LOCK:
            CURRENT_GENERATION += 1
            my_generation = CURRENT_GENERATION
            SUCCESS_COUNTER = 0
        prev_silent = GENERATION_SILENT
        GENERATION_SILENT = True
        Config.CUSTOM_NAME_PREFIX = "AASHISH"
        Config.AUTO_ACT = True if active_mode else False
        Config.SAFE_NO_GL_MODE = False

        cb_lock = threading.Lock()

        def _emit(msg: str):
            if callback:
                with cb_lock:
                    try:
                        callback(msg)
                    except Exception:
                        pass

        mode_label = "Active" if active_mode else "Non-Active"
        _emit(f"[AASHISH GENERATOR] Initializing {mode_label} Guest Generation ({count} accounts, Region: {region})...")

        results = []
        res_lock = threading.Lock()
        stop_evt = threading.Event()
        deadline = time.time() + max(90, 45 * int(count))
        max_workers = min(max(1, int(count)), 4)

        def _worker(idx: int):
            while not stop_evt.is_set() and time.time() < deadline:
                with res_lock:
                    if len(results) >= count:
                        break
                try:
                    _emit(f"[Account {idx}/{count}] Generating guest credentials (AASHISH)...")
                    rec = cls.create_one(region=region, active_mode=active_mode,
                                         callback=callback, thread_id=idx,
                                         generation=my_generation,
                                         total_accounts=count)
                    if rec:
                        with res_lock:
                            if len(results) >= count:
                                break
                            results.append(rec)
                            done = len(results)
                        _emit(f"[OK] [Account {done}/{count}] Created: {rec.get('name')} | UID: {rec.get('uid')} | Status: {rec.get('status')}")
                        if done >= count:
                            stop_evt.set()
                            break
                    elif not stop_evt.is_set():
                        _emit(f"[WARN] [Account {idx}/{count}] Generation failed, retrying...")
                except Exception as e:
                    _emit(f"[WARN] [Account {idx}/{count}] Error: {e}")
                time.sleep(0.3)

        threads = []
        for i in range(1, max_workers + 1):
            t = threading.Thread(target=_worker, args=(i,), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            remaining = max(0.0, deadline - time.time())
            t.join(timeout=remaining + 1.0)
        stop_evt.set()

        GENERATION_SILENT = prev_silent
        _emit(f"Generated {len(results)}/{count} AASHISH accounts successfully.")
        return results



if __name__ == "__main__":
    signal.signal(signal.SIGINT, safe_exit)
    signal.signal(signal.SIGTERM, safe_exit)
    Config.CUSTOM_NAME_PREFIX = "AASHISH"
    try:
        MajorLoginAutoUpdater.load_saved_config()
        refresh_live_game_version()
        main_menu()
    except KeyboardInterrupt:
        safe_exit()
    except Exception as e:
        print_error(f"Error: {e}")
        time.sleep(2)
        os.execv(sys.executable, [sys.executable] + sys.argv)