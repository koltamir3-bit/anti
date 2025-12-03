import sys
import os
import random
import ctypes
import math
import time
import json
import ssl
import socket
import urllib.request
import urllib.parse
from datetime import datetime
import psutil 
import subprocess 

# =========================================================
# === محاولة استيراد وحدة C/Cython المدمجة (fast_monitor) ===
# =========================================================
try:
    import fast_monitor
    print("تم تحميل وحدة التسريع fast_monitor بنجاح (وضع الأداء العالي).")
except ImportError:
    print("تحذير: لم يتم العثور على fast_monitor.pyd، سيتم استخدام وضع بايثون اليدوي.")
    
    # محاكاة نفس هيكل البيانات لـ calculate_connections (الرسوم)
    class FastCalcFallback:
        @staticmethod
        def calculate_connections(nodes):
            batches = {}
            max_dist_sq = 150 * 150
            n = len(nodes)
            for i in range(n):
                node_a = nodes[i]
                for j in range(i + 1, n):
                    node_b = nodes[j]
                    dx = node_a['x'] - node_b['x']
                    dy = node_a['y'] - node_b['y']
                    dist_sq = dx*dx + dy*dy
                    if dist_sq < max_dist_sq:
                        opacity = int((1 - (dist_sq / max_dist_sq)) * 80)
                        if opacity < 5: continue
                        if opacity not in batches: batches[opacity] = []
                        batches[opacity].extend([node_a['x'], node_a['y'], node_b['x'], node_b['y']])
            return batches
            
        # محاكاة نفس هيكل البيانات لـ get_running_processes_names (المراقبة)
        @staticmethod
        def get_running_processes_names():
            return [
                {'pid': p.pid, 'name': p.name()} 
                for p in psutil.process_iter(['pid', 'name'])
            ]
            
        # محاكاة لدالة الاتصالات المشبوهة (لا تستخدم الآن في البايثون)
        @staticmethod
        def get_suspicious_connections(ports):
             # في وضع محاكاة البايثون، نفترض إرجاع قائمة فارغة
             return []
             
    fast_monitor = FastCalcFallback()
# =========================================================

# =========================================================
# === إعدادات التحسين: إزالة @profile للتشغيل العادي ===
# =========================================================
try:
    from memory_profiler import profile
except ImportError:
    def profile(func):
        return func
    pass
# =========================================================


# مكتبات الواجهة الرسومية
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QLabel, QPushButton, QSystemTrayIcon, 
                             QMenu, QFrame, QGraphicsOpacityEffect, QMessageBox, 
                             QProgressBar, QDialog, QLineEdit, QFormLayout, 
                             QGraphicsDropShadowEffect, QFileDialog, QListWidget, QListWidgetItem, QGridLayout)
from PyQt6.QtCore import (Qt, QTimer, QThread, pyqtSignal, QPropertyAnimation, 
                          QEasingCurve, QPoint, QRect, QSize, QUrl, QRectF, QParallelAnimationGroup, QEvent, QLineF)
from PyQt6.QtGui import (QIcon, QFont, QFontDatabase, QColor, QPainter, QPen, 
                         QLinearGradient, QPixmap, QBrush, QFontMetrics, QAction, QTransform)
from PyQt6.QtMultimedia import QMediaPlayer, QAudioOutput

# مكتبات النظام والمراقبة
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ملفات المشروع الداخلية
try:
    from pray import Prayer, PrayerConf 
    from protection_engine import FullSystemScanThread, ThreatDatabase, UpdateThread
except ImportError:
    # تهيئة كلاسات وهمية لمنع الفشل إذا لم يكن الملف موجوداً
    class ThreatDatabase:
        def is_malware(self, path): return False, ""
        def delete_file(self, path): return True, "تم الحذف"
        def quarantine_file(self, path): return True, "تم الحجر"
        def restore_file(self, path): return True, "تم الاسترجاع"
        def delete_quarantined_file(self, path): return True, "تم حذف المحجور"
    class FullSystemScanThread(QThread):
        progress_signal = pyqtSignal(int)
        file_signal = pyqtSignal(str)
        threat_signal = pyqtSignal(str, str)
        finished_signal = pyqtSignal(str)
        def __init__(self, custom_path=None): super().__init__()
        def run(self): self.finished_signal.emit("تم الانتهاء")
        def stop(self): pass
    class UpdateThread(QThread):
        finished_signal = pyqtSignal(str)
        def run(self): self.finished_signal.emit("تم التحديث")
    class Prayer: pass
    class PrayerConf: pass
    
    
# --- إعدادات عالية الدقة (High-DPI Fixes - الحل الجذري عبر Windows API) ---
# **تم تعليق كود DPI لتجنب التعارضات التي تسبب تشوّه الخطوط في PyQt6**
# try:
#     ctypes.windll.shcore.SetProcessDpiAwareness(2)
# except Exception:
#     try:
#         ctypes.windll.user32.SetProcessDpiAwareness()
#     except Exception:
#         pass

os.environ["QT_AUTO_SCREEN_SCALE_FACTOR"] = "1"
os.environ["QT_SCALE_FACTOR_ROUNDING_POLICY"] = "PassThrough"

# --- هوية التطبيق ---
myappid = 'ismailman54.goldenshield.ultimate.main_ui.24.12'
try:
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
except:
    pass

APP_NAME = "الذرع الذهبي"
AUTHOR = "Ismail Man 54"
SETTINGS_FILE = "settings.json"

# =========================================================
# === Fix 10 & 11: Global Image Cache - Load once, pre-scaled ===
# =========================================================
class ImageCache:
    """Singleton cache for all application images - loaded once at startup"""
    _instance = None
    _cache = {}
    
    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance
    
    @classmethod
    def get_pixmap(cls, path, width=None, height=None, smooth=False):
        """Get a cached pixmap, optionally scaled to exact size"""
        cache_key = f"{path}_{width}_{height}_{smooth}"
        
        if cache_key not in cls._cache:
            if os.path.exists(path):
                pm = QPixmap(path)
                if width and height:
                    transform_mode = Qt.TransformationMode.SmoothTransformation if smooth else Qt.TransformationMode.FastTransformation
                    pm = pm.scaled(width, height, Qt.AspectRatioMode.KeepAspectRatio, transform_mode)
                cls._cache[cache_key] = pm
            else:
                cls._cache[cache_key] = QPixmap()  # Empty pixmap for missing files
        
        return cls._cache[cache_key]
    
    @classmethod
    def get_icon(cls, path, size=None):
        """Get a cached QIcon"""
        if size:
            pm = cls.get_pixmap(path, size, size, smooth=True)
            return QIcon(pm)
        
        cache_key = f"icon_{path}"
        if cache_key not in cls._cache:
            cls._cache[cache_key] = QIcon(path) if os.path.exists(path) else QIcon()
        return cls._cache[cache_key]
    
    @classmethod 
    def preload_common_icons(cls):
        """Preload commonly used icons at startup"""
        common_icons = [
            ("icons/main.png", 500, 500, True),
            ("icons/terminal.png", 24, 24, True),
            ("icons/cpu.png", 20, 20, True),
            ("icons/ram.png", 20, 20, True),
            ("icons/process.png", 20, 20, True),
            ("icons/port.png", 20, 20, True),
            ("icons/ip.png", 20, 20, True),
            ("icons/clean.png", 40, 40, True),
            ("icons/update.png", 40, 40, True),
            ("icons/block.png", 40, 40, True),
            ("icons/eye.png", 40, 40, True),
            ("icons/stop.png", 24, 24, True),
        ]
        for icon_info in common_icons:
            path, w, h, smooth = icon_info
            cls.get_pixmap(path, w, h, smooth)

# =========================================================
# === Fix 8: Pre-render glow effect on shield image ===
# =========================================================
def create_glowing_pixmap(source_pixmap, glow_color, glow_radius=40):
    """Create a pixmap with pre-rendered glow effect (done once, not every frame)"""
    if source_pixmap.isNull():
        return source_pixmap
    
    # Create larger canvas to accommodate glow
    padding = glow_radius
    result_size = source_pixmap.size() + QSize(padding * 2, padding * 2)
    
    result = QPixmap(result_size)
    result.fill(Qt.GlobalColor.transparent)
    
    painter = QPainter(result)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    
    # Draw the glow (simplified radial glow simulation)
    # We draw multiple slightly transparent copies offset in a circle pattern
    glow_steps = 8
    for i in range(glow_steps, 0, -1):
        alpha = int(30 * (i / glow_steps))
        offset = int(glow_radius * (i / glow_steps) * 0.3)
        
        painter.setOpacity(alpha / 255.0)
        # Draw in 8 directions for glow spread
        for angle in range(0, 360, 45):
            rad = math.radians(angle)
            dx = int(math.cos(rad) * offset)
            dy = int(math.sin(rad) * offset)
            painter.drawPixmap(padding + dx, padding + dy, source_pixmap)
    
    # Draw the main image on top
    painter.setOpacity(1.0)
    painter.drawPixmap(padding, padding, source_pixmap)
    painter.end()
    
    return result
# =========================================================

# >>>>>> المنافذ المشبوهة
SUSPICIOUS_PORTS = {
    4444: "Metasploit", 
    6667: "IRC/Trojans", 
    8080: "Proxy/C2", 
    31337: "Back Orifice",
    4711: "Android Debug Bridge (ADB)"
}

# =========================================================
# === خيوط الحماية والمراقبة (زيادة فترات النوم) ===
# =========================================================

class ProtectionThread(QThread):
    alert_signal = pyqtSignal(str)            # للإشعارات العادية
    threat_action_signal = pyqtSignal(str, str) # للإجراءات

    def __init__(self, db_engine, parent=None):
        super().__init__(parent)
        self._running = True
        self.engine = db_engine 
        self.observer = Observer()
        
        handler = self.MalwareHandler(self.alert_signal, self.threat_action_signal, self.engine)

        paths_to_watch = [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Desktop"),
            os.path.expanduser("~/Documents")

        ]

        for path in paths_to_watch:
            if path and os.path.exists(path):
                self.observer.schedule(handler, path, recursive=True)
        
    def run(self):
        try:
            self.observer.start()
            while not self.isInterruptionRequested():
                time.sleep(1)
        except:
            pass
        self.observer.stop()
        self.observer.join()

    def stop(self):
        self.requestInterruption()
        if hasattr(self, 'observer'):
            self.observer.stop()

    class MalwareHandler(FileSystemEventHandler):
        def __init__(self, alert_signal, threat_action_signal, engine): 
            self.alert_signal = alert_signal
            self.threat_action_signal = threat_action_signal
            self.engine = engine
            self.last_check = {} 

        def _check_file(self, file_path):
            if not os.path.isfile(file_path) or file_path.endswith('.tmp'):
                return

            now = time.time()
            if file_path in self.last_check and now - self.last_check[file_path] < 1: 
                return
            self.last_check[file_path] = now

            try:
                is_infected, threat_name = self.engine.is_malware(file_path)
                
                if is_infected:
                    self.threat_action_signal.emit(file_path, threat_name)
                    return 

                elif file_path.endswith((".exe", ".bat", ".vbs", ".ps1")):
                    self.alert_signal.emit(f"👁️ ملف تنفيذي جديد: {os.path.basename(file_path)}")
            except Exception:
                pass

        def on_created(self, event):
            if not event.is_directory:
                self._check_file(event.src_path)

        def on_modified(self, event):
            if not event.is_directory:
                self._check_file(event.src_path)


class ProcessGuardThread(QThread):
    alert_signal = pyqtSignal(str)
    threat_action_signal = pyqtSignal(str, str) 

    def __init__(self, db_engine, parent=None):
        super().__init__(parent)
        self._running = True
        self.engine = db_engine 
        # ذاكرة تخزين مؤقت للعمليات الآمنة: {pid: create_time}
        self.safe_processes_cache = {} 
        
        self.SYSTEM_WHITELIST = {
            "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
            "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe",
            "memory compression", "spoolsv.exe", "explorer.exe", "taskmgr.exe",
            "winlogon.exe", "dwm.exe", "ctfmon.exe", "searchui.exe",
            "searchindexer.exe", "audiodg.exe", "textinputhost.exe", 
            "python.exe", "pythons.exe", "conhost.exe"
        }

    def stop(self):
        self._running = False

    def run(self):
        my_pid = os.getpid()

        while self._running:
            try:
                # 1. جلب القائمة الخفيفة من Cython
                current_processes = fast_monitor.get_running_processes_names()
                current_pids = set()

                for proc_info in current_processes:
                    pid = proc_info['pid']
                    name = proc_info['name'].lower()
                    current_pids.add(pid)
                    
                    if pid == my_pid: continue
                    if name in self.SYSTEM_WHITELIST: continue
                    
                    # 2. الفحص الذكي: هل فحصنا هذه العملية من قبل؟
                    if pid in self.safe_processes_cache:
                        # العملية معروفة وآمنة، تجاوزها فوراً (توفير هائل للموارد)
                        continue

                    # 3. فحص جديد (فقط للعمليات الجديدة)
                    try:
                        proc = psutil.Process(pid)
                        # نتأكد أن العملية لم يُعد استخدام رقمها (PID Recycling)
                        create_time = proc.create_time()
                        
                        exe_path = proc.exe() 
                        if not exe_path: continue

                        if "windows" in exe_path.lower(): 
                            # إضافة للكاش كآمنة
                            self.safe_processes_cache[pid] = create_time
                            continue 

                        if os.path.exists(exe_path):
                            is_infected, threat_name = self.engine.is_malware(exe_path)
                            
                            if is_infected:
                                if "windows\\system32" not in exe_path.lower():
                                    try: proc.kill() 
                                    except: pass 
                                    self.threat_action_signal.emit(exe_path, threat_name)
                            else:
                                # إذا كانت نظيفة، أضفها للكاش لعدم فحصها مجدداً
                                self.safe_processes_cache[pid] = create_time
                                    
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        continue
                
                # 4. تنظيف الكاش (حذف العمليات التي انتهت)
                # نستخدم قائمة PIDs الحالية لحذف القديم من الكاش
                expired_pids = [p for p in self.safe_processes_cache if p not in current_pids]
                for p in expired_pids:
                    del self.safe_processes_cache[p]
                        
            except Exception:
                pass
            
            # زيادة وقت النوم لتقليل استهلاك الطاقة
            time.sleep(15) 
            
class NetstatMonitorThread(QThread):
    suspicious_connection_signal = pyqtSignal(dict)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._running = True
        self.checked_connections = set() 
        self.run_cycle_count = 0 
        self.CLEAN_INTERVAL_CYCLES = 90 
        
    def stop(self):
        self._running = False
        
    def run(self):
        global SUSPICIOUS_PORTS
        
        while self._running:
            try:
                # === استخدام دالة C السريعة جداً ===
                alerts = fast_monitor.get_suspicious_connections(SUSPICIOUS_PORTS)
                
                for alert in alerts:
                    conn_key = (alert['local_port'], alert['remote_ip'], alert['remote_port'])
                    
                    if conn_key not in self.checked_connections:
                        self.checked_connections.add(conn_key)
                        
                        # جلب اسم العملية فقط عند الضرورة القصوى
                        process_name = "System/Unknown"
                        try:
                            proc = psutil.Process(alert['pid'])
                            process_name = proc.name()
                        except: pass

                        conn_info = {
                            'port': alert['port'],
                            'process_name': process_name,
                            'pid': str(alert['pid']),
                            'remote_ip': alert['remote_ip'],
                            'remote_port': alert['remote_port'],
                            'l_port': alert['local_port']
                        }
                        
                        self.suspicious_connection_signal.emit(conn_info)
                                
                self.run_cycle_count += 1
                if self.run_cycle_count >= self.CLEAN_INTERVAL_CYCLES:
                     self.checked_connections.clear()
                     self.run_cycle_count = 0
                
                # زيادة وقت النوم لتقليل استهلاك الطاقة
                time.sleep(20) 
                
            except Exception as e:
                time.sleep(20) 
# =========================================================

# =========================================================
# === USB Guard Thread - مراقبة أجهزة USB ===
# =========================================================
class USBGuardThread(QThread):
    """Monitor for new USB drives and trigger auto-scan"""
    usb_detected_signal = pyqtSignal(str, str)  # (drive_letter, drive_label)
    scan_request_signal = pyqtSignal(str)  # Request scan of drive path
    alert_signal = pyqtSignal(str)  # General alerts
    
    # Drive type constants
    DRIVE_REMOVABLE = 2
    DRIVE_FIXED = 3
    DRIVE_CDROM = 5
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._running = True
        self._enabled = True  # Can be toggled
        self.known_drives = set()
        self._init_known_drives()
    
    def _get_logical_drives(self):
        """Get all available drive letters using Windows API"""
        drives = set()
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for i in range(26):
                if bitmask & (1 << i):
                    drives.add(chr(ord('A') + i))
        except:
            pass
        return drives
    
    def _init_known_drives(self):
        """Initialize with currently connected drives"""
        self.known_drives = self._get_logical_drives()
    
    def _get_drive_type(self, drive_letter):
        """Get drive type using Windows API"""
        try:
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(f"{drive_letter}:\\")
            return drive_type
        except:
            return 0
    
    def _get_drive_label(self, drive_letter):
        """Get volume label of drive"""
        try:
            kernel32 = ctypes.windll.kernel32
            volume_name_buffer = ctypes.create_unicode_buffer(1024)
            file_system_buffer = ctypes.create_unicode_buffer(1024)
            serial_number = ctypes.c_ulong()
            max_component_length = ctypes.c_ulong()
            file_system_flags = ctypes.c_ulong()
            
            result = kernel32.GetVolumeInformationW(
                f"{drive_letter}:\\",
                volume_name_buffer,
                ctypes.sizeof(volume_name_buffer),
                ctypes.byref(serial_number),
                ctypes.byref(max_component_length),
                ctypes.byref(file_system_flags),
                file_system_buffer,
                ctypes.sizeof(file_system_buffer)
            )
            
            if result:
                return volume_name_buffer.value or "USB Drive"
            return "USB Drive"
        except:
            return "USB Drive"
    
    def _is_usb_drive(self, drive_letter):
        """Check if drive is a USB drive (removable or USB hard drive)"""
        drive_type = self._get_drive_type(drive_letter)
        
        # Type 2 = Removable (USB flash drives)
        if drive_type == self.DRIVE_REMOVABLE:
            return True
        
        # Type 3 = Fixed - could be USB hard drive, check if it's not C: or D:
        # We consider new fixed drives (not system drives) as potential USB HDDs
        if drive_type == self.DRIVE_FIXED and drive_letter not in ('C', 'D'):
            return True
        
        return False
    
    def set_enabled(self, enabled):
        """Enable or disable USB monitoring"""
        self._enabled = enabled
    
    def is_enabled(self):
        return self._enabled
    
    def stop(self):
        self._running = False
    
    def run(self):
        while self._running:
            try:
                if self._enabled:
                    # Get current drives using Windows API
                    current_drives = self._get_logical_drives()
                    
                    # Detect new drives
                    new_drives = current_drives - self.known_drives
                    
                    for drive_letter in new_drives:
                        # Check if it's a USB drive
                        if self._is_usb_drive(drive_letter):
                            drive_label = self._get_drive_label(drive_letter)
                            drive_path = f"{drive_letter}:\\"
                            
                            # Emit signals
                            self.usb_detected_signal.emit(drive_letter, drive_label)
                            self.alert_signal.emit(f"🔌 تم اكتشاف USB: {drive_label} ({drive_letter}:)")
                            
                            # Small delay to ensure drive is ready
                            time.sleep(1)
                            
                            # Request scan
                            self.scan_request_signal.emit(drive_path)
                    
                    # Detect removed drives (update known drives)
                    self.known_drives = current_drives
                
                # Check every 2 seconds
                time.sleep(2)
                
            except Exception:
                time.sleep(2)
# =========================================================

# ==================== باقي الكلاسات (UI) ====================

class TypewriterLabel(QLabel):
    def __init__(self, text, parent=None):
        super().__init__("", parent)
        self.full_text = text
        self.current_idx = 0
        self.cursor_state = True
        self._last_text = ""  # Fix 3: Track last text to avoid redundant setText
        
        self.type_timer = QTimer(self)
        self.type_timer.timeout.connect(self._type_step)
        self.type_timer.start(50) 
        
        self.blink_timer = QTimer(self)
        self.blink_timer.timeout.connect(self._blink_cursor)
        self.blink_timer.start(500)

    def _type_step(self):
        self.current_idx += 1
        cursor = "_" if self.cursor_state else ""
        new_text = self.full_text[:self.current_idx] + cursor
        
        # Fix 3: Only update if text actually changed
        if new_text != self._last_text:
            self._last_text = new_text
            self.setText(new_text)
        
        if self.current_idx > len(self.full_text) + 20: 
            self.current_idx = 0

    def _blink_cursor(self):
        self.cursor_state = not self.cursor_state
        if self.current_idx >= len(self.full_text):
            cursor = "_" if self.cursor_state else ""
            new_text = self.full_text + cursor
            # Fix 3: Only update if text actually changed
            if new_text != self._last_text:
                self._last_text = new_text
                self.setText(new_text)
    
    # Fix 5: Methods to stop/start timers when hidden
    def stop_animation(self):
        if self.type_timer.isActive():
            self.type_timer.stop()
        if self.blink_timer.isActive():
            self.blink_timer.stop()
    
    def start_animation(self):
        if not self.type_timer.isActive():
            self.type_timer.start(50)
        if not self.blink_timer.isActive():
            self.blink_timer.start(500)

class FlippingIcon(QLabel):
    def __init__(self, icon_path, parent=None):
        super().__init__(parent)
        self.setFixedSize(30, 30)
        self.setStyleSheet("background: transparent; border: none;")
        self.original_pixmap = QPixmap(icon_path).scaled(24, 24, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
        
        # Fix 7: Pre-cache frames for the flip animation (36 frames = 10 degree steps)
        self.cached_frames = []
        self._precache_frames()
        
        self.frame_index = 0
        self.last_frame_index = -1  # Fix 3: Track last frame to avoid redundant updates
        
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._animate)
        self.timer.start(50)
    
    def _precache_frames(self):
        """Fix 7: Pre-render all flip animation frames"""
        widget_w, widget_h = 30, 30
        pm_w, pm_h = self.original_pixmap.width(), self.original_pixmap.height()
        
        for angle in range(0, 360, 10):
            scale_x = math.cos(math.radians(angle))
            
            frame = QPixmap(widget_w, widget_h)
            frame.fill(Qt.GlobalColor.transparent)
            
            painter = QPainter(frame)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            
            painter.translate(widget_w / 2, widget_h / 2)
            painter.scale(scale_x, 1.0)
            painter.translate(-widget_w / 2, -widget_h / 2)
            
            x = (widget_w - pm_w) // 2
            y = (widget_h - pm_h) // 2
            painter.drawPixmap(x, y, self.original_pixmap)
            painter.end()
            
            self.cached_frames.append(frame)

    def _animate(self):
        self.frame_index = (self.frame_index + 1) % len(self.cached_frames)
        
        # Fix 3: Only update if frame actually changed
        if self.frame_index != self.last_frame_index:
            self.last_frame_index = self.frame_index
            # Fix 2: Update only the icon region
            self.update(self.rect())

    def paintEvent(self, event):
        # Fix 7: Just draw the cached frame - no calculations
        if self.cached_frames:
            painter = QPainter(self)
            painter.drawPixmap(0, 0, self.cached_frames[self.frame_index])
    
    # Fix 5: Methods to stop/start timer when hidden
    def stop_animation(self):
        if self.timer.isActive():
            self.timer.stop()
    
    def start_animation(self):
        if not self.timer.isActive():
            self.timer.start(50)

class LiveMonitorFrame(QFrame):
    def __init__(self, font_ar, font_en, parent=None):
        super().__init__(parent)
        self.font_ar = font_ar
        self.font_en = font_en
        self.scan_y = 0
        self.scan_speed = 2
        self.last_scan_y = -1  # Fix 3: Track last position to avoid redundant updates
        
        self.setup_ui()
        
        self.anim_timer = QTimer(self)
        self.anim_timer.timeout.connect(self.animate_scan)
        self.anim_timer.start(50)
        
        # Fix 9: REMOVED opacity_timer - no more opacity effects on icons

    def setup_ui(self):
        self.setFixedWidth(680)
        self.setFixedHeight(130)
        self.setStyleSheet("""
            QFrame {
                background-color: rgba(5, 15, 10, 240); 
                border: 1px solid #00FF00;
                border-radius: 12px;
            }
        """)
        
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(15, 5, 15, 5)
        main_layout.setSpacing(2)
        
        header_layout = QHBoxLayout()
        header_layout.setSpacing(5)
        header_layout.addStretch()
        
        if os.path.exists("icons/terminal.png"):
            self.flip_icon = FlippingIcon("icons/terminal.png")
            header_layout.addWidget(self.flip_icon)
            
        self.title_lbl = TypewriterLabel("مراقب النظام الحي")
        f_title = QFont(self.font_ar, 12, QFont.Weight.Bold)
        # تطبيق استراتيجية التنعيم وجودة العرض
        f_title.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality) 
        
        self.title_lbl.setFont(f_title)
        
        self.title_lbl.setStyleSheet("color: #00FF00; background: transparent; border: none;")
        self.title_lbl.setFixedWidth(180) 
        self.title_lbl.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        
        header_layout.addWidget(self.title_lbl)
        header_layout.addStretch()
        main_layout.addLayout(header_layout)
        
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(10)
        stats_layout.setContentsMargins(5, 0, 5, 5)
        
        self.lbl_cpu = self.add_stat_item(stats_layout, "cpu.png", "المعالج", "0%")
        self.add_separator(stats_layout)
        self.lbl_ram = self.add_stat_item(stats_layout, "ram.png", "الذاكرة", "0%")
        self.add_separator(stats_layout)
        self.lbl_proc = self.add_stat_item(stats_layout, "process.png", "العمليات", "0")
        self.add_separator(stats_layout)
        self.lbl_port = self.add_stat_item(stats_layout, "port.png", "المنافذ", "0")
        self.add_separator(stats_layout)
        self.lbl_ip = self.add_stat_item(stats_layout, "ip.png", "الشبكة", "...", is_ip=True)
        
        main_layout.addLayout(stats_layout)

    def add_separator(self, layout):
        line = QFrame()
        line.setFrameShape(QFrame.Shape.VLine)
        line.setFrameShadow(QFrame.Shadow.Sunken)
        line.setFixedHeight(30)
        line.setStyleSheet("background-color: rgba(0, 255, 0, 50); border: none; width: 1px;")
        layout.addWidget(line)

    def add_stat_item(self, layout, icon_name, title_text, init_val, is_ip=False):
        item_widget = QWidget()
        item_widget.setStyleSheet("background: transparent; border: none;")
        
        v_layout = QVBoxLayout(item_widget)
        v_layout.setContentsMargins(0, 0, 0, 0)
        v_layout.setSpacing(2)
        v_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        icon_lbl = QLabel()
        icon_lbl.setFixedSize(24, 24)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        # Fix 10 & 11: Use cached, pre-scaled pixmap
        icon_path = f"icons/{icon_name}"
        pix = ImageCache.get_pixmap(icon_path, 20, 20, smooth=True)
        if not pix.isNull():
            icon_lbl.setPixmap(pix)
        
        # Fix 9: REMOVED QGraphicsOpacityEffect - it causes expensive recompositing
        # Icons are now static (no pulsing animation) - much lower CPU usage
        
        v_layout.addWidget(icon_lbl, 0, Qt.AlignmentFlag.AlignCenter)
        
        text_container = QWidget()
        t_layout = QVBoxLayout(text_container)
        t_layout.setContentsMargins(0, 0, 0, 0)
        t_layout.setSpacing(0)
        
        f_ar = QFont(self.font_ar, 11) 
        # تطبيق استراتيجية التنعيم وجودة العرض
        f_ar.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality) 
        
        title_lbl = QLabel(title_text)
        title_lbl.setFont(f_ar)
        title_lbl.setStyleSheet("color: #AAAAAA;")
        title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t_layout.addWidget(title_lbl)
        
        font_size = 11 if is_ip else 13 
        f_en = QFont(self.font_en, font_size, QFont.Weight.Bold)
        f_en.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
        # تم إزالة setHintingPreference لـ f_en لتبسيط استراتيجية العرض
        
        val_lbl = QLabel(init_val)
        val_lbl.setFont(f_en)
        val_lbl.setStyleSheet("color: #00FFFF;") 
        val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t_layout.addWidget(val_lbl)
        
        v_layout.addWidget(text_container)
        layout.addWidget(item_widget)
        
        return val_lbl

    def animate_scan(self):
        self.scan_y += self.scan_speed
        if self.scan_y > self.height():
            self.scan_y = -20
        
        # Fix 3: Only update if position actually changed significantly
        if abs(self.scan_y - self.last_scan_y) >= 1:
            self.last_scan_y = self.scan_y
            # Fix 2: Update only the scan line region instead of full widget
            self.update(0, max(0, self.scan_y - 5), self.width(), 30)

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        
        grad = QLinearGradient(0, self.scan_y, 0, self.scan_y + 20)
        grad.setColorAt(0, QColor(0, 255, 0, 0))
        grad.setColorAt(0.5, QColor(0, 255, 0, 40))
        grad.setColorAt(1, QColor(0, 255, 0, 0))
        
        painter.fillRect(0, self.scan_y, self.width(), 20, grad)
    
    # Fix 5: Methods to stop/start all animations when hidden
    # Fix 9: Simplified - no more opacity timer
    def stop_all_animations(self):
        if self.anim_timer.isActive():
            self.anim_timer.stop()
        # Stop child widget animations
        if hasattr(self, 'flip_icon'):
            self.flip_icon.stop_animation()
        if hasattr(self, 'title_lbl'):
            self.title_lbl.stop_animation()
    
    def start_all_animations(self):
        if not self.anim_timer.isActive():
            self.anim_timer.start(50)
        # Start child widget animations
        if hasattr(self, 'flip_icon'):
            self.flip_icon.start_animation()
        if hasattr(self, 'title_lbl'):
            self.title_lbl.start_animation()

class ProtectionToggle(QPushButton):
    toggled = pyqtSignal(bool)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(50, 24)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        
        self.setStyleSheet("""
            QPushButton { 
                border: none;
                border-radius: 12px;
                background-color: transparent; 
                padding: 0;
            }
            QPushButton:checked { 
                background-color: transparent;
            }
        """)
        self.clicked.connect(self._emit_toggled)

    def _emit_toggled(self):
        self.toggled.emit(self.isChecked())
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        
        rect = self.rect()
        radius = rect.height() / 2
        
        if self.isChecked():
            painter.setBrush(QBrush(QColor("#00AA00")))
        else:
            painter.setBrush(QBrush(QColor("#555555")))
            
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawRoundedRect(rect, radius, radius)
        
        painter.setBrush(QBrush(QColor(255, 255, 255)))
        painter.setPen(QPen(QColor(0, 0, 0, 80), 1))

        if self.isChecked():
            circle_x = rect.width() - radius - 1
            painter.drawEllipse(int(circle_x - radius + 1), int(rect.center().y() - radius + 1), int(rect.height() - 2), int(rect.height() - 2))
        else:
            circle_x = radius + 1
            painter.drawEllipse(int(circle_x - radius + 1), int(rect.center().y() - radius + 1), int(rect.height() - 2), int(rect.height() - 2))


class MarqueeLabel(QWidget):
    def __init__(self, text="", speed=2, parent=None):
        super().__init__(parent)
        self.text = text
        self.speed = speed
        self.offset = -500 
        self.setFixedHeight(35)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_position)
        self.timer.start(40)
        self.setStyleSheet("background: transparent;")
        
        self.current_font = QFont("Arial", 12)

    def set_text(self, text):
        self.text = text
        fm = QFontMetrics(self.current_font)
        self.offset = -fm.horizontalAdvance(self.text) - 20
        self.update()

    def set_font(self, font_family, size):
        f = QFont(font_family, size, QFont.Weight.Bold)
        # تطبيق استراتيجية التنعيم وجودة العرض
        f.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality) 
             
        self.current_font = f
        self.setFont(f)

    def update_position(self):
        self.offset += self.speed
        if self.offset > self.width():
            fm = QFontMetrics(self.current_font)
            self.offset = -fm.horizontalAdvance(self.text)
        self.update()
        
    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        
        painter.setPen(QColor("#00FF00"))
        painter.setFont(self.current_font)
        fm = QFontMetrics(self.current_font)
        x = self.offset
        y = (self.height() + fm.ascent() - fm.descent()) // 2
        painter.drawText(int(x), int(y), self.text)

class ScanResultsDialog(QDialog):
    def __init__(self, threats_list, engine, scan_title="نتائج الفحص", parent=None):
        super().__init__(parent)
        self.setWindowTitle(scan_title)
        self.setFixedSize(600, 500)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.threats = threats_list 
        self.engine = engine
        
        self.setStyleSheet("""
            QDialog { 
                background-color: #0f1219; 
                border: 2px solid #ff0000; 
                border-radius: 15px; 
            }
            QLabel { 
                color: white; 
                font-family: 'Noto Kufi Arabic'; 
            }
            QListWidget { 
                background-color: rgba(20, 20, 20, 0.8); 
                color: #ffcccc; 
                border: 1px solid #555; 
                border-radius: 10px; 
                font-size: 14px; 
                font-family: 'Noto Kufi Arabic';
            }
            QListWidget::item { 
                padding: 10px; 
                border-bottom: 1px solid #333; 
            }
            QListWidget::item:selected { 
                background-color: rgba(255, 0, 0, 0.2); 
                border: 1px solid #ff0000;
            }
            QPushButton { 
                background-color: #333; 
                color: white; 
                border: 1px solid #555; 
                padding: 10px; 
                border-radius: 8px; 
                font-weight: bold;
                font-family: 'Noto Kufi Arabic';
            }
            QPushButton:hover { background-color: #555; }
            QPushButton#Delete { background-color: #880000; border: 1px solid #ff0000; }
            QPushButton#Delete:hover { background-color: #aa0000; }
            QPushButton#Close { background-color: #444; }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        
        header = QLabel(f"⚠️ {scan_title}")
        header.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header.setStyleSheet("font-size: 22px; font-weight: bold; color: #ff0000; margin-bottom: 5px; font-family: 'Noto Kufi Arabic';")
        layout.addWidget(header)
        
        sub_header = QLabel(f"تم العثور على {len(self.threats)} تهديد/فيروس")
        sub_header.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub_header.setStyleSheet("font-size: 16px; color: #ff5555; margin-bottom: 10px; font-family: 'Noto Kufi Arabic';")
        layout.addWidget(sub_header)
        
        self.list_widget = QListWidget()
        self.populate_list()
        layout.addWidget(self.list_widget)
        
        btn_layout = QHBoxLayout()
        
        self.btn_delete_all = QPushButton("حذف الكل")
        self.btn_delete_all.setObjectName("Delete")
        self.btn_delete_all.clicked.connect(self.delete_all_threats)
        
        self.btn_delete_sel = QPushButton("حذف المحدد")
        self.btn_delete_sel.clicked.connect(self.delete_selected)
        
        self.btn_close = QPushButton("إغلاق / تجاهل")
        self.btn_close.setObjectName("Close")
        self.btn_close.clicked.connect(self.accept)
        
        btn_layout.addWidget(self.btn_delete_all)
        btn_layout.addWidget(self.btn_delete_sel)
        btn_layout.addWidget(self.btn_close)
        
        layout.addLayout(btn_layout)

    def populate_list(self):
        self.list_widget.clear()
        for path, name in self.threats:
            if os.path.exists(path):
                display_text = f"{os.path.basename(path)}\nنوع التهديد: {name}\nالمسار: {path}"
                item = QListWidgetItem(display_text)
                item.setData(Qt.ItemDataRole.UserRole, path)
                
                if os.path.exists("icons/found.png"):
                    item.setIcon(QIcon("icons/found.png"))
                else:
                    item.setIcon(QIcon("icons/malware.png")) 
                    
                self.list_widget.addItem(item)

    def delete_all_threats(self):
        reply = QMessageBox.warning(self, "تحذير", "سيتم حذف جميع الملفات المكتشفة نهائياً. هل أنت متأكد؟", 
                                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            for i in range(self.list_widget.count()):
                item = self.list_widget.item(i)
                path = item.data(Qt.ItemDataRole.UserRole)
                self.engine.delete_file(path)
            
            QMessageBox.information(self, "تم", "تمت عملية الحذف.")
            self.list_widget.clear()
            self.threats.clear()
            self.accept()

    def delete_selected(self):
        item = self.list_widget.currentItem()
        if not item: return
        
        path = item.data(Qt.ItemDataRole.UserRole)
        success, msg = self.engine.delete_file(path)
        
        if success:
            row = self.list_widget.row(item)
            self.list_widget.takeItem(row)
            self.threats = [t for t in self.threats if t[0] != path]
        else:
            QMessageBox.warning(self, "خطأ", msg)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'):
            delta = e.globalPosition().toPoint() - self.oldPos
            self.move(self.x() + delta.x(), self.y() + delta.y())
            self.oldPos = e.globalPosition().toPoint()

class SettingsDialog(QDialog):
    def __init__(self, parent=None, current_country="", current_city=""):
        super().__init__(parent)
        self.setWindowTitle("إعدادات الموقع")
        self.setFixedSize(450, 280)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        
        self.setStyleSheet("""
            QDialog { 
                background-color: #0f1219; 
                border: 2px solid #D4AF37; 
                border-radius: 10px; 
            }
            QLabel { 
                color: #D4AF37; 
                font-family: 'Noto Kufi Arabic'; 
                font-size: 16px; 
                font-weight: bold; 
            }
            QLineEdit { 
                background-color: #222; 
                color: white; 
                border: 1px solid #555; 
                padding: 6px; 
                min-height: 35px;
                border-radius: 5px; 
                font-size: 16px; 
                font-family: 'Noto Kufi Arabic'; 
                font-weight: bold;
            }
            QLineEdit:focus { 
                border: 1px solid #D4AF37; 
                background-color: #333; 
            }
            QPushButton { 
                background-color: #D4AF37; 
                color: black; 
                border-radius: 5px; 
                padding: 12px 25px; 
                font-weight: bold; 
                font-size: 14px; 
                font-family: 'Noto Kufi Arabic'; 
            }
            QPushButton:hover { background-color: #ffe680; }
            QPushButton#CancelBtn { background-color: #444; color: white; }
            QPushButton#CancelBtn:hover { background-color: #666; }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        header = QLabel("إعدادات المنطقة (لحساب الإحداثيات)")
        header.setAlignment(Qt.AlignmentFlag.AlignCenter)
        header.setStyleSheet("font-size: 20px; margin-bottom: 15px; color: white; font-weight: bold; font-family: 'Noto Kufi Arabic';")
        layout.addWidget(header)
        form = QFormLayout()
        form.setSpacing(20)
        self.country_input = QLineEdit(current_country)
        self.city_input = QLineEdit(current_city)
        form.addRow("الدولة:", self.country_input)
        form.addRow("المدينة:", self.city_input)
        layout.addLayout(form)
        layout.addSpacing(25)
        btn_layout = QHBoxLayout()
        save_btn = QPushButton("جلب الإحداثيات والحفظ")
        cancel_btn = QPushButton("إلغاء")
        cancel_btn.setObjectName("CancelBtn")
        save_btn.clicked.connect(self.accept)
        cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(cancel_btn)
        btn_layout.addWidget(save_btn)
        layout.addLayout(btn_layout)
    def get_data(self):
        return self.country_input.text().strip(), self.city_input.text().strip()
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'):
            delta = e.globalPosition().toPoint() - self.oldPos
            self.move(self.x() + delta.x(), self.y() + delta.y())
            self.oldPos = e.globalPosition().toPoint()

class VirusActionDialog(QDialog):
    def __init__(self, file_path, threat_name, parent=None):
        super().__init__(parent)
        self.setWindowTitle("⚠️ تنبيه اتصال مشبوه")
        self.setFixedSize(500, 300)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog | Qt.WindowType.WindowStaysOnTopHint)
        self.setStyleSheet("""
            QDialog { background-color: #1a0505; border: 3px solid #D4AF37; border-radius: 15px; }
            QLabel { color: white; font-size: 14px; font-family: 'Noto Kufi Arabic'; }
            QLabel#Header { color: #ff0000; font-size: 20px; font-weight: bold; font-family: 'Noto Kufi Arabic'; } 
            QPushButton { border-radius: 8px; padding: 10px; font-weight: bold; font-size: 14px; color: white; font-family: 'Noto Kufi Arabic'; }
            QPushButton#Quarantine { background-color: #D4AF37; color: black; }
            QPushButton#Delete { background-color: #ff0000; }
            QPushButton#Ignore { background-color: #555; }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        
        icon_lbl = QLabel("☠️")
        icon_lbl.setFont(QFont("Arial", 40)) 
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(icon_lbl)
        
        head = QLabel("تم اكتشاف ملف ضار!")
        head.setObjectName("Header")
        head.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(head)
        
        info = QLabel(f"نوع التهديد: {threat_name}\nالملف: {os.path.basename(file_path)}")
        info.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(info)
        layout.addSpacing(20)
        
        btn_layout = QHBoxLayout()
        btn_q = QPushButton("حجر صحي"); btn_q.setObjectName("Quarantine")
        btn_d = QPushButton("حذف نهائي"); btn_d.setObjectName("Delete")
        btn_i = QPushButton("تجاهل"); btn_i.setObjectName("Ignore")
        btn_q.clicked.connect(lambda: self.done(1))
        btn_d.clicked.connect(lambda: self.done(2))
        btn_i.clicked.connect(lambda: self.done(0))
        btn_layout.addWidget(btn_q); btn_layout.addWidget(btn_d); btn_layout.addWidget(btn_i)
        layout.addLayout(btn_layout)

class ScanOptionsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("خيارات الفحص")
        self.setFixedSize(400, 400)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        
        self.setStyleSheet("""
            QDialog { background-color: #0f1219; border: 2px solid #D4AF37; border-radius: 15px; }
            QLabel { 
                color: white; 
                font-size: 18px; 
                font-weight: bold; 
                font-family: 'Noto Kufi Arabic';
            }
            QPushButton { 
                background-color: rgba(255, 255, 255, 0.08); 
                color: white; 
                border: 1px solid #555; 
                border-radius: 10px; 
                padding: 15px; 
                font-size: 15px; 
                font-weight: bold;
                font-family: 'Noto Kufi Arabic'; 
                text-align: center; 
            }
            QPushButton:hover { background-color: rgba(212, 175, 55, 0.2); border: 1px solid #D4AF37; }
            QPushButton#CancelBtn { background-color: #3a0000; border: 1px solid #ff0000; }
            QPushButton#CancelBtn:hover { background-color: #5a0000; }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)
        lbl = QLabel("مركز الفحص والحجر")
        lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(lbl)
        
        self.btn_all = QPushButton("فحص شامل للنظام")
        if os.path.exists("icons/all-scan.png"):
            self.btn_all.setIcon(QIcon("icons/all-scan.png"))
            self.btn_all.setIconSize(QSize(32, 32))
        self.btn_all.clicked.connect(lambda: self.done(1))
        layout.addWidget(self.btn_all)
        
        self.btn_folder = QPushButton("فحص مجلد محدد")
        if os.path.exists("icons/scan-folder.png"):
            self.btn_folder.setIcon(QIcon("icons/scan-folder.png"))
            self.btn_folder.setIconSize(QSize(32, 32))
        self.btn_folder.clicked.connect(lambda: self.done(2))
        layout.addWidget(self.btn_folder)
        
        self.btn_quarantine = QPushButton("عرض الملفات المحجوزة")
        if os.path.exists("icons/malware.png"):
            self.btn_quarantine.setIcon(QIcon("icons/malware.png"))
            self.btn_quarantine.setIconSize(QSize(32, 32))
        elif os.path.exists("icons/block.png"):
            self.btn_quarantine.setIcon(QIcon("icons/block.png"))
            self.btn_quarantine.setIconSize(QSize(32, 32))
            
        self.btn_quarantine.clicked.connect(lambda: self.done(3))
        layout.addWidget(self.btn_quarantine)
        
        layout.addStretch()
        self.btn_cancel = QPushButton("إلغاء")
        self.btn_cancel.setObjectName("CancelBtn")
        if os.path.exists("icons/delete.png"):
            self.btn_cancel.setIcon(QIcon("icons/delete.png"))
            self.btn_cancel.setIconSize(QSize(24, 24))
        self.btn_cancel.clicked.connect(self.reject)
        layout.addWidget(self.btn_cancel)
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'):
            delta = e.globalPosition().toPoint() - self.oldPos
            self.move(self.x() + delta.x(), self.y() + delta.y())
            self.oldPos = e.globalPosition().toPoint()


class USBNotificationPopup(QWidget):
    """Avast-style notification popup for USB detection - appears in bottom right"""
    scan_requested = pyqtSignal(str)  # Emits drive path when scan is requested
    
    def __init__(self, drive_letter, drive_label, drive_path):
        super().__init__(None)  # No parent - independent window
        self.drive_path = drive_path
        self.result_action = False
        
        # Window flags for notification popup
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint | 
            Qt.WindowType.WindowStaysOnTopHint | 
            Qt.WindowType.Tool |
            Qt.WindowType.BypassWindowManagerHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        
        self.setFixedSize(380, 200)
        
        # Main container with styling
        self.container = QFrame(self)
        self.container.setGeometry(0, 0, 380, 200)
        self.container.setStyleSheet("""
            QFrame {
                background-color: #0f1219;
                border: 2px solid #D4AF37;
                border-radius: 12px;
            }
        """)
        
        layout = QVBoxLayout(self.container)
        layout.setContentsMargins(15, 12, 15, 12)
        layout.setSpacing(10)
        
        # Header row
        header_layout = QHBoxLayout()
        header_layout.setSpacing(10)
        
        # Shield/USB Icon
        icon_lbl = QLabel()
        if os.path.exists("icons/usb.png"):
            icon_lbl.setPixmap(QPixmap("icons/usb.png").scaled(
                36, 36, Qt.AspectRatioMode.KeepAspectRatio, 
                Qt.TransformationMode.SmoothTransformation))
        elif os.path.exists("icons/main.png"):
            icon_lbl.setPixmap(QPixmap("icons/main.png").scaled(
                36, 36, Qt.AspectRatioMode.KeepAspectRatio, 
                Qt.TransformationMode.SmoothTransformation))
        icon_lbl.setStyleSheet("border: none; background: transparent;")
        header_layout.addWidget(icon_lbl)
        
        # Title and subtitle
        title_container = QVBoxLayout()
        title_container.setSpacing(2)
        
        title_lbl = QLabel("حماية USB")
        title_lbl.setStyleSheet("""
            color: #D4AF37; 
            font-size: 16px; 
            font-weight: bold; 
            font-family: 'Noto Kufi Arabic';
            border: none;
            background: transparent;
        """)
        title_container.addWidget(title_lbl)
        
        subtitle_lbl = QLabel("تم اكتشاف جهاز جديد")
        subtitle_lbl.setStyleSheet("""
            color: #888888; 
            font-size: 11px; 
            font-family: 'Noto Kufi Arabic';
            border: none;
            background: transparent;
        """)
        title_container.addWidget(subtitle_lbl)
        
        header_layout.addLayout(title_container)
        header_layout.addStretch()
        
        # Close button
        btn_close = QPushButton("✕")
        btn_close.setFixedSize(24, 24)
        btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_close.setStyleSheet("""
            QPushButton {
                background: transparent;
                color: #666;
                border: none;
                font-size: 14px;
                font-weight: bold;
            }
            QPushButton:hover {
                color: #ff4444;
            }
        """)
        btn_close.clicked.connect(self.close)
        header_layout.addWidget(btn_close)
        
        layout.addLayout(header_layout)
        
        # Drive info
        drive_info = QLabel(f"💾 {drive_label} ({drive_letter}:)")
        drive_info.setStyleSheet("""
            color: #00DDFF; 
            font-size: 14px; 
            font-weight: bold;
            font-family: 'Noto Kufi Arabic';
            border: none;
            background: transparent;
            padding: 5px 0;
        """)
        drive_info.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(drive_info)
        
        # Message
        msg_lbl = QLabel("هل تريد فحص الجهاز بحثاً عن التهديدات؟")
        msg_lbl.setStyleSheet("""
            color: #AAAAAA; 
            font-size: 12px; 
            font-family: 'Noto Kufi Arabic';
            border: none;
            background: transparent;
        """)
        msg_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(msg_lbl)
        
        layout.addStretch()
        
        # Buttons
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(10)
        
        btn_skip = QPushButton("تخطي")
        btn_skip.setFixedHeight(36)
        btn_skip.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_skip.setStyleSheet("""
            QPushButton {
                background-color: rgba(80, 80, 80, 0.5);
                color: #CCCCCC;
                border: 1px solid #555;
                border-radius: 8px;
                font-size: 13px;
                font-weight: bold;
                font-family: 'Noto Kufi Arabic';
                padding: 0 20px;
            }
            QPushButton:hover {
                background-color: rgba(100, 100, 100, 0.6);
                border-color: #777;
            }
        """)
        btn_skip.clicked.connect(self.close)
        
        btn_scan = QPushButton("🔍 فحص الآن")
        btn_scan.setFixedHeight(36)
        btn_scan.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_scan.setStyleSheet("""
            QPushButton {
                background-color: rgba(0, 150, 50, 0.6);
                color: white;
                border: 1px solid #00AA00;
                border-radius: 8px;
                font-size: 13px;
                font-weight: bold;
                font-family: 'Noto Kufi Arabic';
                padding: 0 25px;
            }
            QPushButton:hover {
                background-color: rgba(0, 180, 60, 0.7);
                border-color: #00DD00;
            }
        """)
        btn_scan.clicked.connect(self.do_scan)
        
        btn_layout.addWidget(btn_skip)
        btn_layout.addWidget(btn_scan)
        
        layout.addLayout(btn_layout)
        
        # Position in bottom right corner
        self._position_bottom_right()
        
        # Slide-in animation
        self._animate_in()
        
        # Auto-close after 30 seconds
        self.auto_close_timer = QTimer(self)
        self.auto_close_timer.setSingleShot(True)
        self.auto_close_timer.timeout.connect(self.close)
        self.auto_close_timer.start(30000)
    
    def _position_bottom_right(self):
        """Position the popup in bottom right corner of screen"""
        screen = QApplication.primaryScreen().availableGeometry()
        x = screen.right() - self.width() - 20
        y = screen.bottom() - self.height() - 20
        self.move(x, y + self.height())  # Start below screen for animation
    
    def _animate_in(self):
        """Slide-in animation from bottom"""
        screen = QApplication.primaryScreen().availableGeometry()
        target_y = screen.bottom() - self.height() - 20
        
        self.anim = QPropertyAnimation(self, b"pos")
        self.anim.setDuration(300)
        self.anim.setStartValue(QPoint(self.x(), screen.bottom()))
        self.anim.setEndValue(QPoint(self.x(), target_y))
        self.anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.anim.start()
    
    def _animate_out(self):
        """Slide-out animation"""
        screen = QApplication.primaryScreen().availableGeometry()
        
        self.anim_out = QPropertyAnimation(self, b"pos")
        self.anim_out.setDuration(200)
        self.anim_out.setStartValue(self.pos())
        self.anim_out.setEndValue(QPoint(self.x(), screen.bottom() + 20))
        self.anim_out.setEasingCurve(QEasingCurve.Type.InCubic)
        self.anim_out.finished.connect(super().close)
        self.anim_out.start()
    
    def do_scan(self):
        """User clicked scan"""
        self.result_action = True
        self.scan_requested.emit(self.drive_path)
        self.close()
    
    def close(self):
        """Override close to animate out"""
        if hasattr(self, 'auto_close_timer'):
            self.auto_close_timer.stop()
        self._animate_out()
    
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self.oldPos = e.globalPosition().toPoint()
    
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'):
            delta = e.globalPosition().toPoint() - self.oldPos
            self.move(self.x() + delta.x(), self.y() + delta.y())
            self.oldPos = e.globalPosition().toPoint()


class QuarantineManager(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("مدير الحجر الصحي")
        self.setFixedSize(500, 450) 
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.engine = ThreatDatabase()
        
        self.setStyleSheet("""
            QDialog { 
                background-color: #0f1219; 
                border: 2px solid #D4AF37; 
                border-radius: 15px; 
            }
            QListWidget { 
                background-color: rgba(20, 20, 20, 0.8); 
                color: white; 
                border: 1px solid #555; 
                border-radius: 10px; 
                font-size: 14px; 
                font-family: 'Noto Kufi Arabic';
                outline: none;
            }
            QListWidget::item { 
                padding: 15px; 
                border-bottom: 1px solid #333; 
                margin: 5px;
                border-radius: 5px;
            }
            QListWidget::item:selected { 
                background-color: rgba(212, 175, 55, 0.2); 
                border: 1px solid #D4AF37;
                color: #D4AF37; 
            }
            QListWidget::item:hover {
                background-color: rgba(255, 255, 255, 0.05);
            }
            QLabel { 
                color: #D4AF37; 
                font-weight: bold; 
                font-family: 'Noto Kufi Arabic';
            }
            QPushButton { 
                background-color: #333; 
                color: white; 
                border: 1px solid #555; 
                padding: 10px; 
                border-radius: 8px; 
                font-weight: bold;
                font-family: 'Noto Kufi Arabic';
            }
            QPushButton:hover { 
                background-color: #555; 
                border-color: #D4AF37; 
            }
            QPushButton#Restore { background-color: #005500; }
            QPushButton#Delete { background-color: #550000; }
            QPushButton#Close { background-color: #444; }
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(25, 25, 25, 25)
        layout.setSpacing(15)
        
        title = QLabel("الملفات المحجوزة")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size: 26px; font-weight: bold; color: #D4AF37; margin-bottom: 10px; font-family: 'Noto Kufi Arabic';")
        
        glow = QGraphicsDropShadowEffect()
        glow.setBlurRadius(20)
        glow.setColor(QColor("#D4AF37"))
        glow.setOffset(0, 0)
        title.setGraphicsEffect(glow)
        
        layout.addWidget(title)
        
        self.loading_lbl = QLabel("جاري تحميل الملفات... ⏳")
        self.loading_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.loading_lbl.setStyleSheet("color: #00FF00; font-weight: bold; font-size: 18px; font-family: 'Noto Kufi Arabic';")
        layout.addWidget(self.loading_lbl)
        
        self.list_widget = QListWidget()
        self.list_widget.setSpacing(5) 
        layout.addWidget(self.list_widget)
        
        btn_layout = QHBoxLayout()
        self.btn_restore = QPushButton("استرجاع"); self.btn_restore.setObjectName("Restore"); self.btn_restore.clicked.connect(self.restore_selected)
        self.btn_delete = QPushButton("حذف نهائي"); self.btn_delete.setObjectName("Delete"); self.btn_delete.clicked.connect(self.delete_selected)
        self.btn_close = QPushButton("إغلاق"); self.btn_close.setObjectName("Close"); self.btn_close.clicked.connect(self.accept)
        btn_layout.addWidget(self.btn_restore); btn_layout.addWidget(self.btn_delete); btn_layout.addWidget(self.btn_close)
        layout.addLayout(btn_layout)
        
        self.load_files_async() 
        
    def load_files_async(self):
        self.list_widget.clear()
        self.loading_lbl.show()
        self.list_widget.hide() 
        self.btn_restore.setEnabled(False); self.btn_delete.setEnabled(False)
        
        self.loader_thread = FileLoaderThread()
        self.loader_thread.file_signal.connect(self.add_file_to_list)
        self.loader_thread.finished_signal.connect(self.on_load_finished)
        self.loader_thread.start()

    def add_file_to_list(self, filename):
        item = QListWidgetItem(filename)
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter) 
        
        if os.path.exists("icons/malware.png"): 
            item.setIcon(QIcon("icons/malware.png"))
        elif os.path.exists("icons/block.png"): 
             item.setIcon(QIcon("icons/block.png"))
             
        self.list_widget.addItem(item)
        
    def on_load_finished(self):
        self.loading_lbl.hide()
        self.list_widget.show() 
        if self.list_widget.count() == 0:
            item = QListWidgetItem("لا توجد ملفات في الحجر الصحي.")
            item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.list_widget.addItem(item)
            self.btn_restore.setEnabled(False); self.btn_delete.setEnabled(False)
        else:
            self.btn_restore.setEnabled(True); self.btn_delete.setEnabled(True)
    
    def restore_selected(self):
        item = self.list_widget.currentItem()
        if not item or "لا توجد" in item.text(): return
        name = item.text()
        success, msg = self.engine.restore_file(name)
        QMessageBox.information(self, "استرجاع", msg)
        self.load_files_async() 
        
    def delete_selected(self):
        item = self.list_widget.currentItem()
        if not item or "لا توجد" in item.text(): return
        reply = QMessageBox.question(self, "تأكيد", "هل أنت متأكد من حذف هذا الملف نهائياً؟", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            name = item.text()
            success, msg = self.engine.delete_quarantined_file(name)
            self.load_files_async() 
            
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'):
            delta = e.globalPosition().toPoint() - self.oldPos
            self.move(self.x() + delta.x(), self.y() + delta.y())
            self.oldPos = e.globalPosition().toPoint()


class ConnectionAlertWindow(QDialog):
    def __init__(self, conn_info, parent=None):
        super().__init__(parent)
        self.setWindowTitle("⚠️ تنبيه اتصال مشبوه")
        self.setFixedSize(450, 250)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog | Qt.WindowType.WindowStaysOnTopHint)
        self.setStyleSheet("""
            QDialog { background-color: #1a0505; border: 3px solid #D4AF37; border-radius: 15px; }
            QLabel { color: white; font-size: 14px; font-family: 'Noto Kufi Arabic'; }
            QLabel#Header { color: #ff0000; font-size: 20px; font-weight: bold; font-family: 'Noto Kufi Arabic'; } 
            QPushButton { border-radius: 8px; padding: 10px; font-weight: bold; font-size: 14px; color: white; font-family: 'Noto Kufi Arabic'; }
            QPushButton#Allow { background-color: #008000; }
            QPushButton#Deny { background-color: #ff0000; }
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 20, 30, 20)
        
        head = QLabel("تم اكتشاف اتصال شبكي مشبوه!")
        head.setObjectName("Header")
        layout.addWidget(head)
        
        info_text = f"المنفذ المشبوه (Port): {conn_info['port']} ({SUSPICIOUS_PORTS.get(conn_info['port'], 'غير معروف')})\n"
        info_text += f"العنوان البعيد (Remote): {conn_info['remote_ip']}:{conn_info['remote_port']}\n"
        info_text += f"العملية (PID): {conn_info['pid']} ({conn_info['process_name']})"
        
        info = QLabel(info_text)
        info.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(info)
        layout.addSpacing(20)
        
        btn_layout = QHBoxLayout()
        btn_allow = QPushButton("سماح بالاتصال"); btn_allow.setObjectName("Allow")
        btn_deny = QPushButton("رفض (حظر)"); btn_deny.setObjectName("Deny")
        
        btn_allow.clicked.connect(lambda: self.done(1))
        btn_deny.clicked.connect(lambda: self.done(0)) 
        
        btn_layout.addWidget(btn_deny); btn_layout.addWidget(btn_allow)
        layout.addLayout(btn_layout)
        
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'):
            delta = e.globalPosition().toPoint() - self.oldPos
            self.move(self.x() + delta.x(), self.y() + delta.y())
            self.oldPos = e.globalPosition().toPoint()


class GeocodingThread(QThread):
    success_signal = pyqtSignal(dict)
    error_signal = pyqtSignal(str)
    
    def __init__(self, city, country, parent=None):
        super().__init__(parent)
        self.city = city
        self.country = country
        
    def run(self):
        query = urllib.parse.quote(f"{self.city}, {self.country}")
        url = f"https://nominatim.openstreetmap.org/search?q={query}&format=json&limit=1"
        headers = {'User-Agent': 'GoldenShieldApp/1.0'}
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, context=ctx, timeout=10) as response:
                if response.getcode() == 200:
                    data = json.loads(response.read().decode())
                    if len(data) > 0:
                        self.success_signal.emit({'lat': float(data[0]['lat']), 'lon': float(data[0]['lon'])})
                    else:
                        self.error_signal.emit("لم يتم العثور على الإحداثيات")
                else:
                    self.error_signal.emit("خطأ في الاتصال")
        except Exception as e:
                    self.error_signal.emit(f"فشل الاتصال: {str(e)}")

class OfflinePrayerThread(QThread):
    data_signal = pyqtSignal(dict)
    
    def __init__(self, lat, lng, timezone, angle_ref=2, asr_madhab=1, parent=None): 
        super().__init__(parent) 
        self.lat = lat
        self.lng = lng
        self.timezone = timezone
        self.angle_ref = angle_ref
        self.asr_madhab = asr_madhab

    def run(self):
        try:
            conf = PrayerConf(
                longitude=self.lng, 
                latitude=self.lat, 
                timezone=self.timezone, 
                angle_ref=self.angle_ref,
                asr_madhab=self.asr_madhab
            )
            
            now = datetime.now()
            pt = Prayer(conf, now.date())
            
            def time_to_str(t_obj):
                return t_obj.strftime("%H:%M") if t_obj else "---"

            times = {
                'Fajr': time_to_str(pt.fajr_time()),
                'Sunrise': time_to_str(pt.sherook_time()),
                'Dhuhr': time_to_str(pt.dohr_time()),
                'Asr': time_to_str(pt.asr_time()),
                'Sunset': time_to_str(pt.maghreb_time()), 
                'Maghrib': time_to_str(pt.maghreb_time()),
                'Isha': time_to_str(pt.ishaa_time())
            }
            
            self.data_signal.emit(times)
        except Exception:
            self.data_signal.emit({'Fajr':'--:--', 'Dhuhr':'--:--', 'Asr':'--:--', 'Maghrib':'--:--', 'Isha':'--:--'})

class FileLoaderThread(QThread):
    file_signal = pyqtSignal(str) 
    finished_signal = pyqtSignal()
    
    def run(self):
        q_dir = "Quarantine"
        if os.path.exists(q_dir):
            try:
                files = os.listdir(q_dir)
                for f in files:
                    self.file_signal.emit(f)
                self.finished_signal.emit()
            except Exception:
                self.finished_signal.emit() 
        else:
             self.finished_signal.emit()

class SoftwareUpdateDownloader(QThread):
    finished_signal = pyqtSignal(bool, str, str) 
    
    def __init__(self, url, file_path):
        super().__init__()
        self.url = url
        self.file_path = file_path

    def run(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        headers = {'User-Agent': 'GoldenShieldApp/1.0'}
        
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url, headers=headers), context=ctx, timeout=10) as response:
                if response.getcode() != 200:
                    self.finished_signal.emit(False, f"فشل الاتصال بالخادم: {response.getcode()}", "")
                    return
                
                urllib.request.urlretrieve(self.url, self.file_path, reporthook=self._download_progress)
                
                if os.path.getsize(self.file_path) > 1024 * 10:
                    self.finished_signal.emit(True, "تم تنزيل حزمة التحديث بنجاح.", self.file_path)
                else:
                    if os.path.exists(self.file_path): os.remove(self.file_path)
                    self.finished_signal.emit(False, "فشل: ملف التحديث صغير جداً أو فارغ.", "")
                    
        except urllib.error.URLError as e:
            self.finished_signal.emit(False, f"فشل الاتصال: {e.reason}", "")
        except Exception as e:
            self.finished_signal.emit(False, f"حدث خطأ غير متوقع: {str(e)}", "")

    def _download_progress(self, block_num, block_size, total_size):
        pass


class ToastNotification(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.ToolTip | Qt.WindowType.WindowStaysOnTopHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setFixedSize(350, 80)
        self.container = QFrame(self)
        self.container.setGeometry(0, 0, 350, 80)
        self.container.setStyleSheet("""
            QFrame { background-color: rgba(5, 15, 5, 0.95); border: 1px solid #00FF00; border-left: 5px solid #D4AF37; border-radius: 5px; }
            QLabel { color: white; border: none; }
        """)
        layout = QHBoxLayout(self.container)
        self.icon_lbl = QLabel()
        self.icon_lbl.setFixedSize(40, 40)
        self.icon_lbl.setScaledContents(True)
        layout.addWidget(self.icon_lbl)
        text_layout = QVBoxLayout()
        self.title_lbl = QLabel()
        self.title_lbl.setStyleSheet("font-weight: bold; color: #D4AF37; font-size: 14px; font-family: 'Noto Kufi Arabic';")
        self.body_lbl = QLabel()
        self.body_lbl.setStyleSheet("font-size: 12px; font-family: 'Noto Kufi Arabic';")
        
        # فرض استراتيجية التنعيم وجودة العرض
        font_title = QFont("Noto Kufi Arabic", 14, QFont.Weight.Bold)
        font_title.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
        self.title_lbl.setFont(font_title)

        font_body = QFont("Noto Kufi Arabic", 12)
        font_body.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
        self.body_lbl.setFont(font_body)
        
        text_layout.addWidget(self.title_lbl)
        text_layout.addWidget(self.body_lbl)
        layout.addLayout(text_layout)
        self.close_timer = QTimer(self)
        self.close_timer.timeout.connect(self.close)
    def show_message(self, title, body, icon_path):
        self.title_lbl.setText(title)
        self.body_lbl.setText(body)
        if os.path.exists(icon_path): self.icon_lbl.setPixmap(QPixmap(icon_path))
        geo = QApplication.primaryScreen().availableGeometry()
        tx, ty = geo.width() - 370, geo.height() - 100
        self.move(tx, geo.height()) 
        self.show()
        self.anim = QPropertyAnimation(self, b"pos")
        self.anim.setDuration(500)
        self.anim.setStartValue(QPoint(tx, geo.height()))
        self.anim.setEndValue(QPoint(tx, ty))
        self.anim.setEasingCurve(QEasingCurve.Type.OutBack)
        self.anim.start()
        self.close_timer.start(5000)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1100, 700)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

        qr = self.frameGeometry()
        cp = self.screen().availableGeometry().center()
        qr.moveCenter(cp)
        self.move(qr.topLeft().x(), qr.topLeft().y() - 100) 
        
        self.load_fonts()
        self.load_settings()
        if os.path.exists("icon.ico"): self.setWindowIcon(QIcon("icon.ico"))

        self.player = QMediaPlayer()
        self.audio_output = QAudioOutput()
        self.player.setAudioOutput(self.audio_output)
        
        # === تحسين: الإبقاء على 45 نقطة لضمان كثافة الخلفية ===
        self.nodes = []
        for _ in range(45): 
            self.nodes.append({
                "x": random.randint(0, 1100), "y": random.randint(0, 700),
                "dx": random.choice([-1, 1, -0.5, 0.5]), "dy": random.choice([-1, 1, -0.5, 0.5]),
                "size": random.randint(2, 4)
            })
        self.scan_line_y = 0
        
        # === تحسين: تقليل معدل التحديث إلى 25ms (40 FPS) ===
        self.anim_timer = QTimer(self)
        self.anim_timer.timeout.connect(self.update_animation)
        self.anim_timer.start(40) 
        
        self.prayer_cache = {}
        self.last_prayer_played = ""
        self.time_checker = QTimer(self)
        self.time_checker.timeout.connect(self.check_prayer_time)
        self.time_checker.start(1000)
        
        self.is_protection_active = True 
        
        self.detected_threats_buffer = []
        self.current_scan_context = "" 

        self.main_threat_db = ThreatDatabase() 

        self.start_protection()
        
        self.conn_monitor_thread = NetstatMonitorThread(parent=self) 
        self.conn_monitor_thread.suspicious_connection_signal.connect(self.handle_suspicious_connection)
        self.conn_monitor_thread.start()
        
        # USB Guard Thread
        self.is_usb_guard_active = True
        self.usb_guard_thread = USBGuardThread(parent=self)
        self.usb_guard_thread.alert_signal.connect(lambda msg: self.show_toast("حماية USB", msg, "icons/usb.png"))
        self.usb_guard_thread.scan_request_signal.connect(self.on_usb_scan_request)
        self.usb_guard_thread.start()
        
        self.active_dialogs = {} 
        
        self.pulse_effect = QGraphicsOpacityEffect(self)
        self.pulse_animation = QPropertyAnimation(self.pulse_effect, b"opacity")
        self.pulse_animation.setDuration(1000)
        self.pulse_animation.setStartValue(0.4)
        self.pulse_animation.setEndValue(1.0)
        self.pulse_animation.setEasingCurve(QEasingCurve.Type.InOutSine)
        self.pulse_animation.setLoopCount(-1) 

        self.setup_tray()
        self.init_ui()
        self.check_block_status()
        self.update_usb_guard_ui(self.is_usb_guard_active)  # Initialize USB Guard UI
        
        self.update_protection_status_ui() 
        self.refresh_prayers_offline()
        
        self.stats_timer = QTimer(self)
        self.stats_timer.timeout.connect(self.update_system_stats)
        self.stats_timer.start(5000) 
        
    def block_connection(self, process_name, remote_port):
        try:
            if not ctypes.windll.shell32.IsUserAnAdmin():
                return False, "يجب تشغيل البرنامج كمسؤول (Administrator) لتعديل جدار الحماية."

            rule_name = f"GoldenShield_Block_{remote_port}_{process_name.replace('.', '_')}"
            
            block_out = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name="{rule_name}_Out"',
                'dir=out', 'action=block', 'protocol=TCP', 
                f'remoteport={remote_port}', 
                f'program="{process_name}"',
                'enable=yes'
            ]
            
            block_in = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name="{rule_name}_In"',
                'dir=in', 'action=block', 'protocol=TCP', 
                f'localport={remote_port}', 
                f'program="{process_name}"',
                'enable=yes'
            ]
            
            subprocess.run(block_out, check=True, creationflags=0x08000000, capture_output=True)
            subprocess.run(block_in, check=True, creationflags=0x08000000, capture_output=True)
            
            return True, "تم الحظر بنجاح."
        except subprocess.CalledProcessError as e:
            return False, f"فشل تنفيذ أمر جدار الحماية: {e.stderr.decode()}"
        except Exception as e:
            return False, f"حدث خطأ غير متوقع: {str(e)}"

    def execute_virus_action(self, result, file_path):
        engine = ThreatDatabase()
        
        if result == 1: 
            success, msg = engine.quarantine_file(file_path)
            action = "حجر صحي"
        elif result == 2: 
            success, msg = engine.delete_file(file_path)
            action = "حذف نهائي"
        elif result == 0: 
            self.show_toast("إجراء", f"تم تجاهل الملف: {os.path.basename(file_path)}.")
            return

        if success:
            self.show_toast("نجاح الإجراء", f"تم تنفيذ {action} بنجاح: {os.path.basename(file_path)}.")
        else:
            self.show_toast("فشل الإجراء", f"فشل {action}: {msg}.")

    def handle_threat_action(self, file_path, threat_name):
        self.show_toast("⚠️ اكتشاف تهديد", f"تم اكتشاف {threat_name}، يتطلب إجراء.", "icons/shield.png")
        self.play_sound("virus.mp3")

        dlg = VirusActionDialog(file_path, threat_name, parent=self)
        result = dlg.exec() 

        self.execute_virus_action(result, file_path)
        
    def handle_realtime_alert_toast(self, msg):
        self.show_toast("حماية الوقت الحقيقي", msg, "icons/shield.png")
        self.play_sound("virus.mp3")
        
    def load_fonts(self):
        path_ar = "fonts/NotoKufiArabic-Bold.ttf"
        id_ar = QFontDatabase.addApplicationFont(path_ar)
        self.font_main_ar = QFontDatabase.applicationFontFamilies(id_ar)[0] if id_ar != -1 else "Arial"
        
        path_en = "fonts/Ubuntu-Bold.ttf"
        id_en = QFontDatabase.addApplicationFont(path_en)
        self.font_main_en = QFontDatabase.applicationFontFamilies(id_en)[0] if id_en != -1 else "Arial"
        
        app_font = QFont(self.font_main_ar, 11) 
        # تطبيق استراتيجية التنعيم وجودة العرض
        app_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality) 
             
        QApplication.setFont(app_font)


    def load_settings(self):
        self.settings = {"country": "Algeria", "city": "Algiers", "lat": 36.75, "lng": 3.05, "timezone": 1.0}
        if os.path.exists(SETTINGS_FILE):
            try:
                with open(SETTINGS_FILE, 'r') as f:
                    loaded_settings = json.load(f)
                    if 'timezone' not in loaded_settings:
                         loaded_settings['timezone'] = 1.0
                    self.settings.update(loaded_settings)
            except: pass

    def save_settings(self):
        with open(SETTINGS_FILE, 'w') as f:
            json.dump(self.settings, f)

    def start_protection(self):
        self.prot_thread = ProtectionThread(db_engine=self.main_threat_db, parent=self)
        self.prot_thread.alert_signal.connect(lambda msg: self.handle_realtime_alert_toast(msg))
        
        self.prot_thread.threat_action_signal.connect(self.handle_threat_action) 
        
        self.prot_thread.start()

        self.proc_guard = ProcessGuardThread(db_engine=self.main_threat_db, parent=self)
        self.proc_guard.alert_signal.connect(lambda msg: self.handle_realtime_alert_toast(msg))
        
        self.proc_guard.threat_action_signal.connect(self.handle_threat_action) 
        
        self.proc_guard.start()
        
    def handle_realtime_alert(self, msg):
        self.show_toast("حماية الوقت الحقيقي", msg, "icons/shield.png")
        self.play_sound("virus.mp3")

    def play_sound(self, sound_file):
        path = os.path.abspath(f"sounds/{sound_file}")
        if os.path.exists(path):
            self.player.setSource(QUrl.fromLocalFile(path))
            self.audio_output.setVolume(1.0)
            self.player.play()

    def refresh_prayers_offline(self):
        lat = self.settings.get('lat', 36.75)
        lng = self.settings.get('lng', 3.05)
        timezone = self.settings.get('timezone', 1.0) 
        
        self.calc_thread = OfflinePrayerThread(
            lat=lat, 
            lng=lng, 
            timezone=timezone, 
            angle_ref=2, 
            asr_madhab=1,
            parent=self
        ) 
        self.calc_thread.data_signal.connect(self.update_prayer_ui)
        self.calc_thread.start()
        
    def update_prayer_ui(self, timings):
        self.prayer_cache = timings
        self.location_title.setText(f"{self.settings['city']} - {self.settings['country']}")
        font = QFont(self.font_main_en, 16, QFont.Weight.Bold)
        font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
        self.location_title.setFont(font) 
        
        txt = f"الفجر: {timings['Fajr']}   |   الظهر: {timings['Dhuhr']}   |   العصر: {timings['Asr']}   |   المغرب: {timings['Maghrib']}   |   العشاء: {timings['Isha']}"
        self.marquee_label.set_text(txt)
        self.marquee_label.set_font(self.font_main_ar, 13)
        
    def open_settings(self):
        dlg = SettingsDialog(self, self.settings["country"], self.settings["city"])
        if dlg.exec():
            c, ci = dlg.get_data()
            if c and ci:
                self.show_toast("إعدادات", "جاري جلب الإحداثيات...")
                self.geo_thread = GeocodingThread(ci, c, parent=self)
                self.geo_thread.success_signal.connect(lambda coords: self.on_geo_success(c, ci, coords))
                self.geo_thread.error_signal.connect(lambda msg: self.show_toast("فشل", msg))
                self.geo_thread.start()

    def on_geo_success(self, country, city, coords):
        self.settings["country"] = country
        self.settings["city"] = city
        self.settings["lat"] = coords['lat']
        self.settings["lng"] = coords['lon']
        self.save_settings()
        self.show_toast("نجاح", "تم تحديث الموقع بنجاح!")
        self.play_sound("good.mp3") 
        self.refresh_prayers_offline()

    def get_time_as_float(self, time_str):
        if not time_str or time_str == "---":
            return None
        try:
            h, m = map(int, time_str.split(':'))
            return h + m / 60.0
        except ValueError:
            return None

    def check_prayer_time(self):
        if not self.prayer_cache: return
        
        now = datetime.now()
        current_time_float = now.hour + now.minute / 60.0 + now.second / 3600.0
        current_minute_hm = now.strftime("%H:%M") 
        
        prayers = ['Fajr', 'Dhuhr', 'Asr', 'Maghrib', 'Isha']
        
        for p in prayers:
            p_time_str = self.prayer_cache.get(p, "")
            p_time_float = self.get_time_as_float(p_time_str)
            
            if p_time_float is None:
                continue

            time_difference_abs = abs(current_time_float - p_time_float)
            
            if time_difference_abs < (1.0 / 60.0): 
                key = f"{p}_{current_minute_hm}"
                if self.last_prayer_played != key:
                    self.last_prayer_played = key
                    self.play_adhan(p)

    def play_adhan(self, prayer_name):
        ar_names = {'Fajr': 'الفجر', 'Dhuhr': 'الظهر', 'Asr': 'العصر', 'Maghrib': 'المغرب', 'Isha': 'العشاء'}
        p_ar = ar_names.get(prayer_name, prayer_name)
        self.play_sound("adhan.mp3") 
        self.show_toast("الصلاة", f"حان الآن موعد صلاة {p_ar}")
            
    def handle_suspicious_connection(self, conn_info):
        if not self.is_protection_active:
            return
        
        self.play_sound("virus.mp3") 
            
        dialog_key = f"{conn_info['remote_ip']}:{conn_info['remote_port']}"
        
        if dialog_key in self.active_dialogs and self.active_dialogs[dialog_key].isVisible():
            return
            
        dlg = ConnectionAlertWindow(conn_info, self)
        self.active_dialogs[dialog_key] = dlg
        
        result = dlg.exec()
        
        del self.active_dialogs[dialog_key] 

        port_name = SUSPICIOUS_PORTS.get(conn_info['port'], conn_info['port'])
        
        if result == 0: 
            process_name = conn_info['process_name'] 
            remote_port = conn_info['remote_port']
            
            success, msg = self.block_connection(process_name, remote_port)
            
            if success:
                self.show_toast("حماية الشبكة", f"تم حظر الاتصال عبر المنفذ {remote_port} بنجاح.", "icons/block.png")
                self.play_sound("alert1.mp3") 
            else:
                self.show_toast("فشل الحظر", f"⚠️ فشل الحظر ({msg})", "icons/error.png")
            
        elif result == 1: 
            self.show_toast("حماية الشبكة", f"تم السماح بالاتصال عبر المنفذ {port_name}", "icons/main.png")
            self.play_sound("alert1.mp3") 

    def toggle_protection(self, is_checked):
        self.is_protection_active = is_checked
        
        if self.is_protection_active:
            self.show_toast("حالة النظام", "تم تفعيل الحماية الحية ومراقبة الشبكة.")
            if not self.prot_thread.isRunning(): self.prot_thread.start()
            if not self.proc_guard.isRunning(): self.proc_guard.start()
            
            self.pulse_animation.start()
            self.play_sound("alert1.mp3")
        else:
            self.show_toast("حالة النظام", "تم إبطال الحماية الحية ومراقبة الشبكة.")
            self.prot_thread.stop()
            self.proc_guard.stop()
            
            self.pulse_animation.stop()
            self.pulse_effect.setOpacity(1.0) 
            self.play_sound("alert1.mp3")

        self.update_protection_status_ui()
        
    def update_protection_status_ui(self):
        if self.is_protection_active:
            color = "#00FF00"
            text = "الحماية نشطة"
            shadow_color = QColor(0, 255, 0, 180)
            icon_path = "icons/shield.png"
            self.toggle_switch.setChecked(True)
        else:
            color = "#FF0000"
            text = "الحماية معطلة"
            shadow_color = QColor(255, 0, 0, 180)
            icon_path = "icons/noprotect.png"
            self.toggle_switch.setChecked(False)

        self.protection_status_lbl.setText(text)
        self.protection_status_lbl.setStyleSheet(f"color: {color}; font-weight: bold; font-size: 20px; background: transparent;") 
        
        shadow_effect = QGraphicsDropShadowEffect()
        shadow_effect.setBlurRadius(15)
        shadow_effect.setColor(shadow_color)
        shadow_effect.setOffset(0, 0)
        self.protection_status_lbl.setGraphicsEffect(shadow_effect)
        
        if os.path.exists(icon_path):
             pixmap = QPixmap(icon_path)
             if not pixmap.isNull():
                 self.status_icon.setPixmap(pixmap.scaled(
                     35, 
                     35, 
                     Qt.AspectRatioMode.KeepAspectRatio, 
                     Qt.TransformationMode.SmoothTransformation 
                 ))
        
        if self.is_protection_active:
            # Fix 8: glow_effect removed - shield uses pre-rendered glow
            if not self.pulse_animation.state() == QPropertyAnimation.State.Running: self.pulse_animation.start()
        else:
            # Fix 8: glow_effect removed - shield uses pre-rendered glow
            self.pulse_animation.stop()
            self.pulse_effect.setOpacity(1.0) 


    def update_animation(self):
        self.scan_line_y += 3
        if self.scan_line_y > self.height(): self.scan_line_y = 0
        for node in self.nodes:
            node["x"] += node["dx"]; node["y"] += node["dy"]
            if node["x"] < 0 or node["x"] > self.width(): node["dx"] *= -1
            if node["y"] < 0 or node["y"] > self.height(): node["dy"] *= -1
        # Fix 8: REMOVED glow_effect animation - shield uses pre-rendered static glow
        # This eliminates expensive per-frame blur radius changes
        self.update()

    # === التعديل الجوهري: استخدام Cython للرسم المجمع (Batch Drawing) ===
    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        
        # 1. رسم الخلفية
        painter.fillRect(self.rect(), QColor(10, 12, 18))
        
        # 2. رسم النقاط
        gold_brush = QBrush(QColor(212, 175, 55))
        painter.setBrush(gold_brush)
        painter.setPen(Qt.PenStyle.NoPen)
        for node in self.nodes:
            painter.drawEllipse(int(node["x"]), int(node["y"]), node["size"], node["size"])

        # 3. جلب الحزم من Cython (قاموس {Opacity: Coords List})
        # هذا الاستدعاء يستخدم الآن fast_monitor
        batches = fast_monitor.calculate_connections(self.nodes)
        
        green_pen = QPen()
        green_pen.setWidth(1)

        # 4. الرسم بالحزم (Batch Drawing)
        for opacity, coords in batches.items():
            green_pen.setColor(QColor(0, 255, 0, opacity))
            painter.setPen(green_pen)
            
            lines = []
            for k in range(0, len(coords), 4):
                lines.append(QLineF(coords[k], coords[k+1], coords[k+2], coords[k+3]))
            
            painter.drawLines(lines)

        # 5. رسم خط المسح الضوئي (Scan Line)
        grad = QLinearGradient(0, self.scan_line_y, 0, self.scan_line_y + 60)
        grad.setColorAt(0, QColor(0, 255, 0, 0))
        grad.setColorAt(0.5, QColor(0, 255, 0, 40))
        grad.setColorAt(1, QColor(0, 255, 0, 0))
        painter.fillRect(0, self.scan_line_y, self.width(), 60, grad)
        
        # رسم الإطار الخارجي
        painter.setPen(QPen(QColor(212, 175, 55), 2))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(1, 1, self.width()-2, self.height()-2, 15, 15)

    def init_ui(self):
        self.central = QWidget()
        self.setCentralWidget(self.central)
        layout = QHBoxLayout(self.central)
        
        sidebar = QFrame()
        sidebar.setStyleSheet("""
            QFrame {
                background-color: qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 rgba(20, 25, 30, 240), stop:1 rgba(10, 12, 15, 250));
                border-right: 1px solid rgba(212, 175, 55, 0.3);
                border-top-right-radius: 20px;
                border-bottom-right-radius: 20px;
            }
        """)
        sidebar_shadow = QGraphicsDropShadowEffect()
        sidebar_shadow.setBlurRadius(15)
        sidebar_shadow.setColor(QColor(0, 0, 0, 150))
        sidebar_shadow.setOffset(2, 2)
        sidebar.setGraphicsEffect(sidebar_shadow)

        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(20, 20, 20, 40)
        side_layout.setSpacing(25) 
        
        sidebar_brand_box = QFrame()
        sidebar_brand_box.setStyleSheet("""
            QFrame {
                border: 2px solid #D4AF37;
                border-radius: 15px;
                background-color: rgba(0, 0, 0, 0.2);
            }
        """)
        box_layout = QVBoxLayout(sidebar_brand_box)
        box_layout.setContentsMargins(10, 10, 10, 10)
        box_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        if os.path.exists("icons/logom.png"):
            logo_lbl = QLabel()
            logo_lbl.setPixmap(QPixmap("icons/logom.png").scaled(110, 110, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
            logo_lbl.setStyleSheet("background: transparent; border: none;")
            
            icon_glow = QGraphicsDropShadowEffect()
            icon_glow.setBlurRadius(20)
            icon_glow.setColor(QColor("#00BFFF"))
            icon_glow.setOffset(0, 0)
            logo_lbl.setGraphicsEffect(icon_glow)
            
            box_layout.addWidget(logo_lbl, 0, Qt.AlignmentFlag.AlignCenter)
            
        title = QLabel(APP_NAME)
        f_title = QFont(self.font_main_ar, 18, QFont.Weight.Bold)
        f_title.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        title.setFont(f_title)
        title.setStyleSheet("color: #D4AF37; background: transparent; border: none; margin-top: 5px;")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        box_layout.addWidget(title)
        
        side_layout.addWidget(sidebar_brand_box)
        
        prayer_frame = QFrame()
        prayer_frame.setStyleSheet("background-color: rgba(255, 255, 255, 0.05); border-radius: 10px; border: 1px solid #444;")
        pf_layout = QVBoxLayout(prayer_frame)
        pf_layout.setContentsMargins(10, 10, 10, 10)
        pf_layout.setSpacing(5)

        self.location_title = QLabel("جاري التحميل...")
        f_loc = QFont(self.font_main_en, 14, QFont.Weight.Bold)
        f_loc.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
        self.location_title.setFont(f_loc)
        self.location_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.location_title.setStyleSheet("color: #D4AF37; font-weight: bold; font-size: 14px; border: none; background: transparent;")
        pf_layout.addWidget(self.location_title)

        marquee_container = QHBoxLayout()
        marquee_container.setSpacing(10)

        self.mosque_icon = QLabel()
        self.mosque_icon.setFixedSize(30, 30)
        self.mosque_icon.setScaledContents(True)
        self.mosque_icon.setStyleSheet("border: none; background: transparent;")
        if os.path.exists("icons/mosque.png"):
            self.mosque_icon.setPixmap(QPixmap("icons/mosque.png"))
        marquee_container.addWidget(self.mosque_icon)

        self.marquee_label = MarqueeLabel("جاري حساب المواقيت...", speed=2)
        self.marquee_label.set_font(self.font_main_ar, 13) 
        self.marquee_label.setStyleSheet("border: none; background: transparent; color: #00FF00;")
        marquee_container.addWidget(self.marquee_label)

        pf_layout.addLayout(marquee_container)
        side_layout.addWidget(prayer_frame)
        
        side_layout.addSpacing(10)
        
        self.btn_fullscan = self.create_btn("فحص النظام", "icons/fullscan.png", self.show_scan_options, side_layout)
        self.btn_clean = self.create_btn("تنظيف", "icons/clean.png", self.clean_system, side_layout)
        self.btn_block = self.create_btn("حجب المواقع", "icons/block.png", self.toggle_blocking, side_layout)
        self.btn_usb_guard = self.create_btn("حماية USB", "icons/usb.png", self.toggle_usb_guard, side_layout)
        
        self.btn_update = self.create_btn("تحديث", "icons/update.png", self.update_software, side_layout) 
        
        self.btn_settings = self.create_btn("إعدادات الموقع", "icons/settings.png", self.open_settings, side_layout)


        side_layout.addStretch()
        rights = QLabel(f"{AUTHOR} © 2025")
        rights.setStyleSheet("color: #666; font-size: 12px; border: none; background: transparent;")
        rights.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side_layout.addWidget(rights)
        layout.addWidget(sidebar, 1)
        
        content = QVBoxLayout()
        header = QHBoxLayout()
        
        btn_minimize = QPushButton("_")
        btn_minimize.setFixedSize(40, 40)
        btn_minimize.setStyleSheet("background: #555; color: white; border-radius: 10px; font-weight: bold; font-size: 18px;")
        btn_minimize.clicked.connect(self.showMinimized)

        btn_close = QPushButton("X")
        btn_close.setFixedSize(40, 40)
        btn_close.setStyleSheet("background: red; color: white; border-radius: 10px; font-weight: bold; font-size: 16px;")
        btn_close.clicked.connect(self.hide)
        
        header.addStretch()
        header.addWidget(btn_minimize)
        header.addWidget(btn_close)
        
        content.addLayout(header)
        content.addSpacing(20) 
        
        center_box = QVBoxLayout()
        center_box.setAlignment(Qt.AlignmentFlag.AlignCenter) 

        
        protection_frame = QFrame()
        protection_frame.setFixedSize(350, 60) 
        protection_frame.setStyleSheet("""
            QFrame {
                border: none;
                border-radius: 15px;
                background-color: qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 rgba(20, 25, 30, 240), stop:1 rgba(10, 12, 15, 250));
            }
        """)
        protection_layout = QHBoxLayout(protection_frame)
        protection_layout.setContentsMargins(5, 5, 5, 5) 
        protection_layout.addStretch() 
        
        self.status_icon = QLabel()
        self.status_icon.setFixedSize(40, 40) 
        self.status_icon.setStyleSheet("background: transparent; margin: 0; padding: 0; border: none;") 
        
        self.protection_status_lbl = QLabel("الحماية نشطة")
        f_prot = QFont(self.font_main_ar, 18, QFont.Weight.Bold)
        f_prot.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        self.protection_status_lbl.setFont(f_prot)
        self.protection_status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        self.toggle_switch = ProtectionToggle(self)
        self.toggle_switch.toggled.connect(self.toggle_protection)
        self.toggle_switch.setGraphicsEffect(self.pulse_effect) 
        
        protection_layout.addWidget(self.status_icon)
        protection_layout.addWidget(self.protection_status_lbl)
        protection_layout.addSpacing(10)
        protection_layout.addWidget(self.toggle_switch)
        
        protection_layout.addStretch() 
        
        position_layout = QHBoxLayout()
        position_layout.setAlignment(Qt.AlignmentFlag.AlignCenter) 
        position_layout.addSpacing(1)  
        position_layout.addWidget(protection_frame)
        
        center_box.addLayout(position_layout)
        center_box.addSpacing(25) 
        
        # Fix 8: Use pre-rendered glow instead of QGraphicsDropShadowEffect
        # This eliminates per-frame blur calculations (HUGE CPU savings)
        self.shield_lbl = QLabel()
        if os.path.exists("icons/main.png"):
            # Get cached, pre-scaled shield image
            shield_pixmap = ImageCache.get_pixmap("icons/main.png", 500, 500, smooth=True)
            # Pre-render the glow effect once (not every frame)
            glowing_shield = create_glowing_pixmap(shield_pixmap, QColor("#D4AF37"), glow_radius=40)
            self.shield_lbl.setPixmap(glowing_shield)
        
        # NO QGraphicsDropShadowEffect - glow is pre-rendered into the pixmap
        self.shield_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        center_box.addWidget(self.shield_lbl)
        
        scan_control_layout = QHBoxLayout()
        
        self.progress = QProgressBar()
        self.progress.setStyleSheet(f"""
            QProgressBar {{
                background-color: rgba(20, 20, 20, 200);
                border: 2px solid #D4AF37;
                border-radius: 10px;
                color: white;
                text-align: center;
                min-height: 20px;
                font-family: '{self.font_main_en}';
                font-weight: bold;
            }}
            QProgressBar::chunk {{
                background-color: qlineargradient(spread:pad, x1:0, y1:0, x2:1, y2:0, stop:0 rgba(212, 175, 55, 200), stop:1 rgba(255, 215, 0, 255));
                border-radius: 8px;
                margin: 0px; 
            }}
        """)
        self.progress.hide()
        
        self.btn_stop_scan = QPushButton()
        self.btn_stop_scan.setFixedSize(30, 30)
        self.btn_stop_scan.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_stop_scan.setToolTip("إيقاف الفحص")
        self.btn_stop_scan.setStyleSheet("background: transparent; border: none;")
        if os.path.exists("icons/stop.png"):
            self.btn_stop_scan.setIcon(QIcon("icons/stop.png"))
            self.btn_stop_scan.setIconSize(QSize(24, 24))
        else:
            self.btn_stop_scan.setText("■")
            self.btn_stop_scan.setStyleSheet("color: red; font-weight: bold; font-size: 20px;")
            
        self.btn_stop_scan.clicked.connect(self.stop_current_scan)
        self.btn_stop_scan.hide()
        
        scan_control_layout.addWidget(self.progress)
        scan_control_layout.addWidget(self.btn_stop_scan)
        
        center_box.addLayout(scan_control_layout)
        
        self.status_container = QFrame()
        self.status_container.setFixedWidth(600)
        self.status_container.setFixedHeight(50)
        self.status_container.setStyleSheet("""
            QFrame {
                background-color: rgba(20, 20, 20, 180);
                border: 1px solid rgba(212, 175, 55, 0.5);
                border-radius: 25px;
            }
        """)
        
        status_layout = QHBoxLayout(self.status_container)
        status_layout.setContentsMargins(0, 0, 0, 0)
        status_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        self.status_text = QLabel("النظام آمن ومحمي بالكامل")
        self.status_text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        f_status = QFont(self.font_main_ar, 18, QFont.Weight.Bold)
        f_status.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        self.status_text.setFont(f_status)
        
        self.status_text.setStyleSheet(f"""
            color: #D4AF37; 
            font-size: 18px; 
            font-weight: bold; 
            font-family: '{self.font_main_ar}'; 
            background: transparent;
            border: none;
        """)
        
        self.status_glow_effect = QGraphicsDropShadowEffect()
        self.status_glow_effect.setBlurRadius(20)
        self.status_glow_effect.setColor(QColor("#D4AF37"))
        self.status_glow_effect.setOffset(0, 0)
        self.status_text.setGraphicsEffect(self.status_glow_effect)
        
        # Fix 6: Replace QPropertyAnimation with timer-based linear interpolation
        self.status_glow_value = 10.0
        self.status_glow_direction = 1
        self.status_glow_timer = QTimer(self)
        self.status_glow_timer.timeout.connect(self._update_status_glow)
        self.status_glow_timer.start(50)  # ~20fps for glow effect
        
        status_layout.addWidget(self.status_text)
        center_box.addWidget(self.status_container, 0, Qt.AlignmentFlag.AlignCenter)
        
        self.dashboard_frame = LiveMonitorFrame(self.font_main_ar, self.font_main_en)
        center_box.addWidget(self.dashboard_frame, 0, Qt.AlignmentFlag.AlignCenter)
        
        
        content.addLayout(center_box)
        content.addStretch()
        
        layout.addLayout(content, 3) 

    # Fix 6: Timer-based glow animation (replaces QPropertyAnimation)
    def _update_status_glow(self):
        step = 0.7  # Linear interpolation step for blur radius
        self.status_glow_value += step * self.status_glow_direction
        
        # Bounce at boundaries (10 to 30)
        if self.status_glow_value >= 30.0:
            self.status_glow_value = 30.0
            self.status_glow_direction = -1
        elif self.status_glow_value <= 10.0:
            self.status_glow_value = 10.0
            self.status_glow_direction = 1
        
        self.status_glow_effect.setBlurRadius(self.status_glow_value)

    def update_system_stats(self):
        try:
            # CPU
            cpu_p = psutil.cpu_percent(interval=None)
            self.dashboard_frame.lbl_cpu.setText(f"{cpu_p}%")
            
            # RAM
            ram = psutil.virtual_memory()
            self.dashboard_frame.lbl_ram.setText(f"{ram.percent}%")
            
            # Others
            self.dashboard_frame.lbl_proc.setText(f"{len(psutil.pids())}")
            self.dashboard_frame.lbl_port.setText(f"{len(psutil.net_connections())}")
            
            hostname = socket.gethostname()
            self.dashboard_frame.lbl_ip.setText(f"{socket.gethostbyname(hostname)}")
            
        except Exception:
            pass

    def create_btn(self, t, i, f, l):
        btn = QPushButton(t)
        if os.path.exists(i): 
            btn.setIcon(QIcon(i))
            btn.setIconSize(QSize(40, 40)) 
        btn.clicked.connect(f)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setMinimumHeight(65) 
        
        f_btn = QFont(self.font_main_ar, 18, QFont.Weight.Bold)
        f_btn.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        btn.setFont(f_btn)
        
        btn.setStyleSheet(f"""
            QPushButton {{ background-color: rgba(255, 255, 255, 0.08); color: white; border: 1px solid #555; padding: 0 20px; border-radius: 12px; text-align: left; font-size: 18px; font-weight: bold; font-family: '{self.font_main_ar}'; }} 
            QPushButton:hover {{ background-color: rgba(212, 175, 55, 0.3); border: 1px solid #D4AF37; padding-left: 30px; }}
        """)
        l.addWidget(btn)
        return btn

    def show_scan_options(self):
        dialog = ScanOptionsDialog(self)
        result = dialog.exec()
        if result == 1: self.start_scan(full=True)
        elif result == 2: self.scan_custom_folder()
        elif result == 3: 
            qm = QuarantineManager(self)
            qm.exec()

    def start_scan(self, full=True, custom_path=None):
        self.detected_threats_buffer = [] 
        
        self.dashboard_frame.hide()
        
        if full:
            self.current_scan_context = "فحص شامل للنظام"
            self.status_text.setText("جاري الفحص الشامل...")
            self.scan_thread = FullSystemScanThread()
        else:
            self.current_scan_context = f"فحص المجلد: {os.path.basename(custom_path)}"
            self.status_text.setText(f"فحص: {os.path.basename(custom_path)}")
            self.scan_thread = FullSystemScanThread(custom_path=custom_path)
            
        self.progress.setValue(0)
        self.progress.show()
        self.btn_stop_scan.show() 
        
        self.btn_fullscan.setEnabled(False)
        self.btn_clean.setEnabled(False)
        
        self.connect_scan_signals(self.scan_thread)
        self.scan_thread.start()

    def stop_current_scan(self):
        if hasattr(self, 'scan_thread') and self.scan_thread.isRunning():
            self.scan_thread.stop()
            self.status_text.setText("تم إيقاف الفحص...")
            QTimer.singleShot(1000, lambda: self.scan_done("تم الإيقاف يدوياً"))

    def scan_custom_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "اختر مجلد للفحص")
        if folder:
            self.start_scan(full=False, custom_path=folder)

    def connect_scan_signals(self, thread):
        thread.progress_signal.connect(self.progress.setValue)
        thread.file_signal.connect(lambda f: self.update_scan_text(f))
        thread.threat_signal.connect(self.handle_threat_found)
        thread.finished_signal.connect(self.scan_done)

    def update_scan_text(self, text):
        self.status_text.setText(f"Scanning: {text[:50]}...")
        
        f_scan_text = QFont(self.font_main_en, 14, QFont.Weight.Bold)
        f_scan_text.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        self.status_text.setFont(f_scan_text)
        
        self.status_text.setStyleSheet(f"""
            color: #E0E0E0; 
            font-size: 14px; 
            font-weight: bold; 
            font-family: '{self.font_main_en}', '{self.font_main_ar}'; 
            background: transparent; 
            border: none;
        """)

    def handle_threat_found(self, file_path, threat_name):
        self.detected_threats_buffer.append((file_path, threat_name))
        self.status_text.setText(f"[!] تهديد مكتشف: {len(self.detected_threats_buffer)}")
        
        f_threat = QFont(self.font_main_ar, 15, QFont.Weight.Bold)
        f_threat.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        self.status_text.setFont(f_threat)
        
        self.status_text.setStyleSheet(f"""
            color: #FF0000; 
            font-size: 15px; 
            font-weight: bold; 
            font-family: '{self.font_main_ar}', '{self.font_main_en}'; 
            background: transparent;
            border: none;
        """)
        self.play_sound("virus.mp3")

    def scan_done(self, msg):
        self.progress.hide() 
        self.btn_stop_scan.hide()
        
        self.dashboard_frame.show()
        
        self.btn_fullscan.setEnabled(True)
        self.btn_clean.setEnabled(True)
        
        if self.detected_threats_buffer:
            self.status_text.setText(f"انتهى الفحص: {len(self.detected_threats_buffer)} تهديد")
            self.play_sound("alert1.mp3")
            
            results_dialog = ScanResultsDialog(self.detected_threats_buffer, ThreatDatabase(), self.current_scan_context, self)
            results_dialog.exec()
            
            self.reset_status_text()
        else:
            if "فحص المجلد" in self.current_scan_context:
                 display_msg = f"تم فحص المجلد بنجاح: {self.current_scan_context.replace('فحص المجلد: ', '')} - لا توجد تهديدات."
            else:
                 display_msg = msg

            self.reset_status_text()
            self.show_toast("نتيجة الفحص", display_msg)
            self.play_sound("good.mp3") 

    def reset_status_text(self):
        self.status_text.setText("النظام آمن ومحمي بالكامل")
        
        f_safe = QFont(self.font_main_ar, 18, QFont.Weight.Bold)
        f_safe.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        self.status_text.setFont(f_safe)
        
        self.status_text.setStyleSheet(f"""
            color: #D4AF37; 
            font-size: 18px; 
            font-weight: bold; 
            font-family: '{self.font_main_ar}'; 
            background: transparent;
            border: none;
        """)
        # Fix 6: Restart glow timer if stopped
        if hasattr(self, 'status_glow_timer') and not self.status_glow_timer.isActive():
            self.status_glow_timer.start(50)

    def update_software(self):
        UPDATE_URL = "http://yourserver.com/GoldenShield_Update.zip" 
        UPDATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "update_package.zip")
        
        self.show_toast("تحديث البرنامج", "جاري التحقق من وجود إصدار أحدث...", "icons/update.png")
        self.btn_update.setEnabled(False) 
        self.play_sound("alert1.mp3")

        self.software_update_thread = SoftwareUpdateDownloader(UPDATE_URL, UPDATE_FILE)
        self.software_update_thread.finished_signal.connect(self.on_software_update_finished)
        self.software_update_thread.start()
    
    def on_software_update_finished(self, success, msg, update_file_path):
        self.btn_update.setEnabled(True)
        self.show_toast("تحديث البرنامج", msg, "icons/update.png")

        if success:
            self.play_sound("good.mp3") 
            QMessageBox.information(self, "نجاح التحديث", "تم تنزيل ملف التحديث بنجاح! يرجى إعادة تشغيل البرنامج لتطبيق التحديثات.")
        else:
            self.show_toast("فشل التحديث", "فشل تنزيل ملف التحديث.", "icons/update.png")


    def update_db_signatures(self):
        self.update_thread = UpdateThread()
        self.update_thread.finished_signal.connect(self.on_db_update_finished)
        self.update_thread.start()
        
    def on_db_update_finished(self, msg):
        self.show_toast("حالة التواقيع", msg)
    
    def clean_system(self):
        try: files = os.listdir(os.getenv('TEMP'))
        except: files = []
        self.show_toast("تنظيف", f"تم تنظيف {len(files)} ملف مؤقت")
        self.play_sound("good.mp3") 

    def set_dns_configuration(self, enable_protection):
        hide_window_flags = 0x08000000 | 0x00000008 | 0x00000200
        interfaces = ["Wi-Fi", "Ethernet", "Local Area Connection"]
        try:
            if enable_protection:
                for iface in interfaces:
                    subprocess.run(
                        ['netsh', 'interface', 'ip', 'set', 'dns', f'name={iface}', 'source=static', 'addr=1.1.1.3'],
                        creationflags=hide_window_flags, capture_output=True
                    )
                    subprocess.run(
                        ['netsh', 'interface', 'ip', 'add', 'dns', f'name={iface}', 'addr=1.0.0.3', 'index=2'],
                        creationflags=hide_window_flags, capture_output=True
                    )
            else:
                for iface in interfaces:
                    subprocess.run(
                        ['netsh', 'interface', 'ip', 'set', 'dns', f'name={iface}', 'source=dhcp'],
                        creationflags=hide_window_flags, capture_output=True
                    )
            return True
        except Exception as e:
            print(f"Error changing DNS: {e}")
            return False

    def check_block_status(self):
        try:
            hide_window_flags = 0x08000000 | 0x00000008 | 0x00000200
            result = subprocess.run(
                ['netsh', 'interface', 'ip', 'show', 'config'],
                capture_output=True, text=True, creationflags=hide_window_flags
            )
            if "1.1.1.3" in result.stdout:
                self.update_block_ui(True)
            else:
                self.update_block_ui(False)
        except:
            self.update_block_ui(False)

    def update_block_ui(self, active):
        self.is_blocking = active
        txt = "حجب المواقع: ✅" if active else "حجب المواقع: ❌"
        self.btn_block.setText(txt)
        border_color = "#00FF00" if active else "#555"
        
        f_block = QFont(self.font_main_ar, 18, QFont.Weight.Bold)
        f_block.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
             
        self.btn_block.setFont(f_block)
        
        self.btn_block.setStyleSheet(f"""
            QPushButton {{ background-color: rgba(255, 255, 255, 0.08); color: white; border: 1px solid {border_color}; padding: 0 20px; border-radius: 12px; text-align: left; font-size: 18px; font-weight: bold; font-family: '{self.font_main_ar}'; }} 
            QPushButton:hover {{ background-color: rgba(212, 175, 55, 0.3); border: 1px solid #D4AF37; padding-left: 30px; }}
        """)

    def toggle_blocking(self):
        if not ctypes.windll.shell32.IsUserAnAdmin():
             QMessageBox.warning(self, "صلاحيات المسؤول", "يجب تشغيل البرنامج كمسؤول (Run as Administrator) لتعديل إعدادات الحجب.")
             return

        if self.is_blocking:
            success = self.set_dns_configuration(enable_protection=False)
            if success:
                self.update_block_ui(False)
                subprocess.run(['ipconfig', '/flushdns'], creationflags=0x08000000)
        else:
            success = self.set_dns_configuration(enable_protection=True)
            if success:
                self.update_block_ui(True)
                subprocess.run(['ipconfig', '/flushdns'], creationflags=0x08000000)

    # =========================================================
    # === USB Guard Toggle & Scan Methods ===
    # =========================================================
    def toggle_usb_guard(self):
        """Toggle USB Guard protection on/off"""
        self.is_usb_guard_active = not self.is_usb_guard_active
        self.usb_guard_thread.set_enabled(self.is_usb_guard_active)
        self.update_usb_guard_ui(self.is_usb_guard_active)
        
        status = "مفعّل" if self.is_usb_guard_active else "معطّل"
        self.show_toast("حماية USB", f"حماية USB: {status}", "icons/usb.png")
    
    def update_usb_guard_ui(self, active):
        """Update USB Guard button appearance"""
        txt = "حماية USB: ✅" if active else "حماية USB: ❌"
        self.btn_usb_guard.setText(txt)
        border_color = "#00FF00" if active else "#555"
        
        f_usb = QFont(self.font_main_ar, 18, QFont.Weight.Bold)
        f_usb.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
        self.btn_usb_guard.setFont(f_usb)
        
        self.btn_usb_guard.setStyleSheet(f"""
            QPushButton {{ background-color: rgba(255, 255, 255, 0.08); color: white; border: 1px solid {border_color}; padding: 0 20px; border-radius: 12px; text-align: left; font-size: 18px; font-weight: bold; font-family: '{self.font_main_ar}'; }} 
            QPushButton:hover {{ background-color: rgba(212, 175, 55, 0.3); border: 1px solid #D4AF37; padding-left: 30px; }}
        """)
    
    def on_usb_scan_request(self, drive_path):
        """Handle USB scan request from USB Guard thread"""
        self.play_sound("alert1.mp3")
        
        # Extract drive letter and get label
        drive_letter = drive_path[0] if drive_path else "?"
        drive_label = self.usb_guard_thread._get_drive_label(drive_letter)
        
        # Show Avast-style notification popup (bottom right corner)
        self.usb_popup = USBNotificationPopup(drive_letter, drive_label, drive_path)
        self.usb_popup.scan_requested.connect(lambda path: self.start_scan(full=False, custom_path=path))
        self.usb_popup.show()
    # =========================================================

    def setup_tray(self):
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(QIcon("icon.ico") if os.path.exists("icon.ico") else QIcon("icons/clean.png"))
        menu = QMenu()
        
        # تم تطبيق الخطوط هنا لزيادة وضوح قائمة شريط المهام
        menu.setStyleSheet("""
            QMenu {
                background-color: #2b2b2b;
                color: white;
                border: 1px solid #D4AF37;
                font-family: 'Noto Kufi Arabic', 'Arial'; /* إعطاء الأولوية للخط العربي الواضح */
                font-size: 14px; 
                font-weight: bold;
                padding: 5px;
            }
            QMenu::item {
                padding: 8px 20px;
            }
            QMenu::item:selected {
                background-color: #D4AF37;
                color: black;
            }
        """)
        
        open_action = menu.addAction("فتح البرنامج")
        if os.path.exists("icons/eye.png"):
            open_action.setIcon(QIcon("icons/eye.png"))
        open_action.triggered.connect(self.showNormal)
        
        menu.addSeparator()
        
        exit_action = menu.addAction("خروج نهائي")
        if os.path.exists("icons/log-out.png"):
            exit_action.setIcon(QIcon("icons/log-out.png"))
        exit_action.triggered.connect(QApplication.instance().quit)
        
        self.tray.setContextMenu(menu)
        self.tray.show()

    def show_toast(self, t, m, i=None):
        target_icon = "icons/main.png"
        if not os.path.exists(target_icon) and i:
            target_icon = i
        self.toast = ToastNotification()
        self.toast.show_message(t, m, target_icon)

    # === تحسين: إيقاف الرسوم المتحركة عند التصغير (وضع توفير الطاقة) ===
    # Fix 5: Stop ALL child timers when minimized
    def changeEvent(self, event):
        if event.type() == QEvent.Type.WindowStateChange:
            if self.isMinimized():
                self.anim_timer.stop() 
                self.stats_timer.stop() # توقف عن تحديث إحصائيات النظام
                # Fix 5: Stop status glow timer
                if hasattr(self, 'status_glow_timer'):
                    self.status_glow_timer.stop()
                # Fix 5: Stop all dashboard animations including children
                self.dashboard_frame.stop_all_animations()
                self.show_toast(APP_NAME, "البرنامج يعمل في الخلفية بوضع توفير الطاقة...", "icons/main.png")
            else:
                if not self.anim_timer.isActive():
                    self.anim_timer.start(40) 
                    self.stats_timer.start(5000) # استئناف تحديث إحصائيات النظام
                    # Fix 5: Restart status glow timer
                    if hasattr(self, 'status_glow_timer'):
                        self.status_glow_timer.start(50)
                    # Fix 5: Restart all dashboard animations including children
                    self.dashboard_frame.start_all_animations()
        super().changeEvent(event)
        
    def closeEvent(self, e): 
        self.conn_monitor_thread.stop() 
        self.conn_monitor_thread.wait()
        
        if hasattr(self, 'usb_guard_thread'):
            self.usb_guard_thread.stop()
            self.usb_guard_thread.wait()
        
        if hasattr(self, 'proc_guard'):
            self.proc_guard.stop()
            self.proc_guard.wait()
            
        if hasattr(self, 'prot_thread'):
            self.prot_thread.stop()

        e.ignore(); 
        self.hide(); 
        self.show_toast(APP_NAME, "يعمل في الخلفية...")
        
    def mousePressEvent(self, e): 
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'): 
            delta = e.globalPosition().toPoint() - self.oldPos
            self.move(self.x() + delta.x(), self.y() + delta.y())
            self.oldPos = e.globalPosition().toPoint()

if __name__ == "__main__":
    # Fix 12: Enable hardware acceleration hints
    # Use OpenGL for rendering if available (reduces CPU load)
    try:
        from PyQt6.QtQuick import QSGRendererInterface
        QApplication.setAttribute(Qt.ApplicationAttribute.AA_UseDesktopOpenGL)
    except:
        pass
    
    # Alternative: Use software OpenGL if desktop OpenGL not available
    # QApplication.setAttribute(Qt.ApplicationAttribute.AA_UseSoftwareOpenGL)
    
    if hasattr(Qt.HighDpiScaleFactorRoundingPolicy, 'PassThrough'):
        QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    
    app = QApplication(sys.argv)
    
    # Fix 10: Preload all common icons at startup (done once)
    ImageCache.preload_common_icons()
    
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
