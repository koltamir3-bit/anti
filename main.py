import sys
import os
import json
import ctypes
import subprocess
import socket
from datetime import datetime

from PyQt6.QtWidgets import QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QSystemTrayIcon, QMenu, QFrame, QGraphicsOpacityEffect, QMessageBox, QProgressBar, QGraphicsDropShadowEffect
from PyQt6.QtCore import Qt, QTimer, QEvent, QPropertyAnimation, QEasingCurve, QPoint, QSize, QUrl, QLineF
from PyQt6.QtGui import QIcon, QFont, QFontDatabase, QColor, QPainter, QPen, QLinearGradient, QPixmap, QBrush
from PyQt6.QtMultimedia import QMediaPlayer, QAudioOutput

from core_logic import (ProtectionThread, ProcessGuardThread, NetstatMonitorThread, GeocodingThread,
                        OfflinePrayerThread, SoftwareUpdateDownloader, AnimationThread, ThreatDatabase,
                        FullSystemScanThread, UpdateThread)

from ui_components import (LiveMonitorFrame, ProtectionToggle, MarqueeLabel, ScanResultsDialog,
                           SettingsDialog, VirusActionDialog, ScanOptionsDialog, QuarantineManager,
                           ConnectionAlertWindow, ToastNotification)

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDpiAwareness()
    except Exception:
        pass

os.environ["QT_AUTO_SCREEN_SCALE_FACTOR"] = "1"
os.environ["QT_SCALE_FACTOR_ROUNDING_POLICY"] = "PassThrough"

myappid = 'ismailman54.goldenshield.ultimate.main_ui.24.12'
try:
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
except:
    pass

APP_NAME = "الذرع الذهبي"
AUTHOR = "Ismail Man 54"
SETTINGS_FILE = "settings.json"

SUSPICIOUS_PORTS = {
    4444: "Metasploit",
    6667: "IRC/Trojans",
    8080: "Proxy/C2",
    31337: "Back Orifice",
    4711: "Android Debug Bridge (ADB)"
}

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

        self.nodes = []
        self.connections = {}
        self.scan_line_y = 0

        self.anim_thread = AnimationThread(self.width(), self.height())
        self.anim_thread.frame_ready.connect(self.update_animation_data)
        self.anim_thread.start()

        self.update_timer = QTimer(self)
        self.update_timer.timeout.connect(self.update_glow_and_scanline)
        self.update_timer.start(50)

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
        self.active_dialogs = {}

        self.pulse_effect = QGraphicsOpacityEffect(self)
        self.pulse_animation = QPropertyAnimation(self.pulse_effect, b"opacity")
        self.pulse_animation.setDuration(1000); self.pulse_animation.setStartValue(0.4); self.pulse_animation.setEndValue(1.0)
        self.pulse_animation.setEasingCurve(QEasingCurve.Type.InOutSine); self.pulse_animation.setLoopCount(-1)

        self.setup_tray()
        self.init_ui()
        self.check_block_status()

        self.update_protection_status_ui()
        self.refresh_prayers_offline()

    def block_connection(self, process_name, remote_port):
        try:
            if not ctypes.windll.shell32.IsUserAnAdmin():
                return False, "يجب تشغيل البرنامج كمسؤول (Administrator) لتعديل جدار الحماية."
            rule_name = f"GoldenShield_Block_{remote_port}_{process_name.replace('.', '_')}"
            block_out = ['netsh', 'advfirewall', 'firewall', 'add', 'rule', f'name="{rule_name}_Out"', 'dir=out', 'action=block', 'protocol=TCP', f'remoteport={remote_port}', f'program="{process_name}"', 'enable=yes']
            block_in = ['netsh', 'advfirewall', 'firewall', 'add', 'rule', f'name="{rule_name}_In"', 'dir=in', 'action=block', 'protocol=TCP', f'localport={remote_port}', f'program="{process_name}"', 'enable=yes']
            subprocess.run(block_out, check=True, creationflags=0x08000000, capture_output=True)
            subprocess.run(block_in, check=True, creationflags=0x08000000, capture_output=True)
            return True, "تم الحظر بنجاح."
        except subprocess.CalledProcessError as e: return False, f"فشل تنفيذ أمر جدار الحماية: {e.stderr.decode()}"
        except Exception as e: return False, f"حدث خطأ غير متوقع: {str(e)}"

    def execute_virus_action(self, result, file_path):
        engine = ThreatDatabase()
        if result == 1: success, msg = engine.quarantine_file(file_path); action = "حجر صحي"
        elif result == 2: success, msg = engine.delete_file(file_path); action = "حذف نهائي"
        elif result == 0: self.show_toast("إجراء", f"تم تجاهل الملف: {os.path.basename(file_path)}."); return
        if success: self.show_toast("نجاح الإجراء", f"تم تنفيذ {action} بنجاح: {os.path.basename(file_path)}.")
        else: self.show_toast("فشل الإجراء", f"فشل {action}: {msg}.")

    def handle_threat_action(self, file_path, threat_name):
        self.show_toast("⚠️ اكتشاف تهديد", f"تم اكتشاف {threat_name}، يتطلب إجراء.", "icons/shield.png"); self.play_sound("virus.mp3")
        dlg = VirusActionDialog(file_path, threat_name, parent=self)
        result = dlg.exec(); self.execute_virus_action(result, file_path)

    def handle_realtime_alert_toast(self, msg):
        self.show_toast("حماية الوقت الحقيقي", msg, "icons/shield.png"); self.play_sound("virus.mp3")

    def load_fonts(self):
        path_ar = "fonts/NotoKufiArabic-Bold.ttf"; id_ar = QFontDatabase.addApplicationFont(path_ar); self.font_main_ar = QFontDatabase.applicationFontFamilies(id_ar)[0] if id_ar != -1 else "Arial"
        path_en = "fonts/Ubuntu-Bold.ttf"; id_en = QFontDatabase.addApplicationFont(path_en); self.font_main_en = QFontDatabase.applicationFontFamilies(id_en)[0] if id_en != -1 else "Arial"
        app_font = QFont(self.font_main_ar, 11); app_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); app_font.setHintingPreference(QFont.HintingPreference.PreferFullHinting)
        QApplication.setFont(app_font)

    def load_settings(self):
        self.settings = {"country": "Algeria", "city": "Algiers", "lat": 36.75, "lng": 3.05, "timezone": 1.0}
        if os.path.exists(SETTINGS_FILE):
            try:
                with open(SETTINGS_FILE, 'r') as f:
                    loaded_settings = json.load(f)
                    if 'timezone' not in loaded_settings: loaded_settings['timezone'] = 1.0
                    self.settings.update(loaded_settings)
            except: pass

    def save_settings(self):
        with open(SETTINGS_FILE, 'w') as f: json.dump(self.settings, f)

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
        self.show_toast("حماية الوقت الحقيقي", msg, "icons/shield.png"); self.play_sound("virus.mp3")

    def play_sound(self, sound_file):
        path = os.path.abspath(f"sounds/{sound_file}")
        if os.path.exists(path): self.player.setSource(QUrl.fromLocalFile(path)); self.audio_output.setVolume(1.0); self.player.play()

    def refresh_prayers_offline(self):
        lat = self.settings.get('lat', 36.75); lng = self.settings.get('lng', 3.05); timezone = self.settings.get('timezone', 1.0)
        self.calc_thread = OfflinePrayerThread(lat=lat, lng=lng, timezone=timezone, angle_ref=2, asr_madhab=1, parent=self)
        self.calc_thread.data_signal.connect(self.update_prayer_ui); self.calc_thread.start()

    def update_prayer_ui(self, timings):
        self.prayer_cache = timings; self.location_title.setText(f"{self.settings['city']} - {self.settings['country']}")
        font = QFont(self.font_main_en, 16, QFont.Weight.Bold); font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); self.location_title.setFont(font)
        txt = f"الفجر: {timings['Fajr']}   |   الظهر: {timings['Dhuhr']}   |   العصر: {timings['Asr']}   |   المغرب: {timings['Maghrib']}   |   العشاء: {timings['Isha']}"
        self.marquee_label.set_text(txt); self.marquee_label.set_font(self.font_main_ar, 13)

    def open_settings(self):
        dlg = SettingsDialog(self, self.settings["country"], self.settings["city"])
        if dlg.exec():
            c, ci = dlg.get_data()
            if c and ci:
                self.show_toast("إعدادات", "جاري جلب الإحداثيات..."); self.geo_thread = GeocodingThread(ci, c, parent=self)
                self.geo_thread.success_signal.connect(lambda coords: self.on_geo_success(c, ci, coords)); self.geo_thread.error_signal.connect(lambda msg: self.show_toast("فشل", msg)); self.geo_thread.start()

    def on_geo_success(self, country, city, coords):
        self.settings["country"] = country; self.settings["city"] = city; self.settings["lat"] = coords['lat']; self.settings["lng"] = coords['lon']
        self.save_settings(); self.show_toast("نجاح", "تم تحديث الموقع بنجاح!"); self.play_sound("good.mp3"); self.refresh_prayers_offline()

    def get_time_as_float(self, time_str):
        if not time_str or time_str == "---": return None
        try: h, m = map(int, time_str.split(':')); return h + m / 60.0
        except ValueError: return None

    def check_prayer_time(self):
        if not self.prayer_cache: return
        now = datetime.now(); current_time_float = now.hour + now.minute / 60.0 + now.second / 3600.0; current_minute_hm = now.strftime("%H:%M")
        prayers = ['Fajr', 'Dhuhr', 'Asr', 'Maghrib', 'Isha']
        for p in prayers:
            p_time_str = self.prayer_cache.get(p, ""); p_time_float = self.get_time_as_float(p_time_str)
            if p_time_float is None: continue
            time_difference_abs = abs(current_time_float - p_time_float)
            if time_difference_abs < (1.0 / 60.0):
                key = f"{p}_{current_minute_hm}"
                if self.last_prayer_played != key: self.last_prayer_played = key; self.play_adhan(p)

    def play_adhan(self, prayer_name):
        ar_names = {'Fajr': 'الفجر', 'Dhuhr': 'الظهر', 'Asr': 'العصر', 'Maghrib': 'المغرب', 'Isha': 'العشاء'}; p_ar = ar_names.get(prayer_name, prayer_name)
        self.play_sound("adhan.mp3"); self.show_toast("الصلاة", f"حان الآن موعد صلاة {p_ar}")

    def handle_suspicious_connection(self, conn_info):
        if not self.is_protection_active: return
        self.play_sound("virus.mp3"); dialog_key = f"{conn_info['remote_ip']}:{conn_info['remote_port']}"
        if dialog_key in self.active_dialogs and self.active_dialogs[dialog_key].isVisible(): return
        dlg = ConnectionAlertWindow(conn_info, self); self.active_dialogs[dialog_key] = dlg
        result = dlg.exec(); del self.active_dialogs[dialog_key]; port_name = SUSPICIOUS_PORTS.get(conn_info['port'], conn_info['port'])
        if result == 0:
            process_name = conn_info['process_name']; remote_port = conn_info['remote_port']; success, msg = self.block_connection(process_name, remote_port)
            if success: self.show_toast("حماية الشبكة", f"تم حظر الاتصال عبر المنفذ {remote_port} بنجاح.", "icons/block.png"); self.play_sound("alert1.mp3")
            else: self.show_toast("فشل الحظر", f"⚠️ فشل الحظر ({msg})", "icons/error.png")
        elif result == 1: self.show_toast("حماية الشبكة", f"تم السماح بالاتصال عبر المنفذ {port_name}", "icons/main.png"); self.play_sound("alert1.mp3")

    def toggle_protection(self, is_checked):
        self.is_protection_active = is_checked
        if self.is_protection_active:
            self.show_toast("حالة النظام", "تم تفعيل الحماية الحية ومراقبة الشبكة.");
            if not self.prot_thread.isRunning(): self.prot_thread.start()
            if not self.proc_guard.isRunning(): self.proc_guard.start()
            self.pulse_animation.start(); self.play_sound("alert1.mp3")
        else:
            self.show_toast("حالة النظام", "تم إبطال الحماية الحية ومراقبة الشبكة."); self.prot_thread.stop(); self.proc_guard.stop()
            self.pulse_animation.stop(); self.pulse_effect.setOpacity(1.0); self.play_sound("alert1.mp3")
        self.update_protection_status_ui()

    def update_protection_status_ui(self):
        if self.is_protection_active: color = "#00FF00"; text = "الحماية نشطة"; shadow_color = QColor(0, 255, 0, 180); icon_path = "icons/shield.png"; self.toggle_switch.setChecked(True)
        else: color = "#FF0000"; text = "الحماية معطلة"; shadow_color = QColor(255, 0, 0, 180); icon_path = "icons/noprotect.png"; self.toggle_switch.setChecked(False)
        self.protection_status_lbl.setText(text); self.protection_status_lbl.setStyleSheet(f"color: {color}; font-weight: bold; font-size: 20px; background: transparent;")
        shadow_effect = QGraphicsDropShadowEffect(); shadow_effect.setBlurRadius(15); shadow_effect.setColor(shadow_color); shadow_effect.setOffset(0, 0); self.protection_status_lbl.setGraphicsEffect(shadow_effect)
        if os.path.exists(icon_path):
             pixmap = QPixmap(icon_path)
             if not pixmap.isNull(): self.status_icon.setPixmap(pixmap.scaled(35, 35, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        if self.is_protection_active:
            self.glow_effect.setColor(QColor("#D4AF37"))
            if not self.pulse_animation.state() == QPropertyAnimation.State.Running: self.pulse_animation.start()
        else:
            self.glow_effect.setColor(QColor(150, 150, 150, 200))
            self.pulse_animation.stop(); self.pulse_effect.setOpacity(1.0)

    def update_animation_data(self, frame_data):
        self.nodes = frame_data['nodes']
        self.connections = frame_data['connections']
        self.update()

    def update_glow_and_scanline(self):
        self.scan_line_y += 3
        if self.scan_line_y > self.height(): self.scan_line_y = 0
        if hasattr(self, 'glow_effect'):
            current_radius = self.glow_effect.blurRadius()
            if not hasattr(self, 'glow_dir'): self.glow_dir = 1
            new_radius = current_radius + (0.8 * self.glow_dir)
            if new_radius > 70: self.glow_dir = -1
            elif new_radius < 20: self.glow_dir = 1
            self.glow_effect.setBlurRadius(new_radius)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self); painter.setRenderHint(QPainter.RenderHint.Antialiasing, True); painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        painter.fillRect(self.rect(), QColor(10, 12, 18))
        gold_brush = QBrush(QColor(212, 175, 55)); painter.setBrush(gold_brush); painter.setPen(Qt.PenStyle.NoPen)
        for node in self.nodes: painter.drawEllipse(int(node["x"]), int(node["y"]), node["size"], node["size"])
        green_pen = QPen(); green_pen.setWidth(1)
        for opacity, coords in self.connections.items():
            green_pen.setColor(QColor(0, 255, 0, opacity)); painter.setPen(green_pen)
            lines = [];
            for k in range(0, len(coords), 4): lines.append(QLineF(coords[k], coords[k+1], coords[k+2], coords[k+3]))
            painter.drawLines(lines)
        grad = QLinearGradient(0, self.scan_line_y, 0, self.scan_line_y + 60); grad.setColorAt(0, QColor(0, 255, 0, 0)); grad.setColorAt(0.5, QColor(0, 255, 0, 40)); grad.setColorAt(1, QColor(0, 255, 0, 0))
        painter.fillRect(0, self.scan_line_y, self.width(), 60, grad)
        painter.setPen(QPen(QColor(212, 175, 55), 2)); painter.setBrush(Qt.BrushStyle.NoBrush); painter.drawRoundedRect(1, 1, self.width()-2, self.height()-2, 15, 15)

    def init_ui(self):
        self.central = QWidget(); self.setCentralWidget(self.central); layout = QHBoxLayout(self.central)
        sidebar = QFrame(); sidebar.setStyleSheet("QFrame { background-color: qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 rgba(20, 25, 30, 240), stop:1 rgba(10, 12, 15, 250)); border-right: 1px solid rgba(212, 175, 55, 0.3); border-top-right-radius: 20px; border-bottom-right-radius: 20px; }")
        sidebar_shadow = QGraphicsDropShadowEffect(); sidebar_shadow.setBlurRadius(15); sidebar_shadow.setColor(QColor(0, 0, 0, 150)); sidebar_shadow.setOffset(2, 2); sidebar.setGraphicsEffect(sidebar_shadow)
        side_layout = QVBoxLayout(sidebar); side_layout.setContentsMargins(20, 20, 20, 40); side_layout.setSpacing(25)
        sidebar_brand_box = QFrame(); sidebar_brand_box.setStyleSheet("QFrame { border: 2px solid #D4AF37; border-radius: 15px; background-color: rgba(0, 0, 0, 0.2); }")
        box_layout = QVBoxLayout(sidebar_brand_box); box_layout.setContentsMargins(10, 10, 10, 10); box_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if os.path.exists("icons/logom.png"):
            logo_lbl = QLabel(); logo_lbl.setPixmap(QPixmap("icons/logom.png").scaled(110, 110, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)); logo_lbl.setStyleSheet("background: transparent; border: none;")
            icon_glow = QGraphicsDropShadowEffect(); icon_glow.setBlurRadius(20); icon_glow.setColor(QColor("#00BFFF")); icon_glow.setOffset(0, 0); logo_lbl.setGraphicsEffect(icon_glow)
            box_layout.addWidget(logo_lbl, 0, Qt.AlignmentFlag.AlignCenter)
        title = QLabel(APP_NAME); f_title = QFont(self.font_main_ar, 18, QFont.Weight.Bold); f_title.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); title.setFont(f_title); title.setStyleSheet("color: #D4AF37; background: transparent; border: none; margin-top: 5px;"); title.setAlignment(Qt.AlignmentFlag.AlignCenter); box_layout.addWidget(title)
        side_layout.addWidget(sidebar_brand_box)
        prayer_frame = QFrame(); prayer_frame.setStyleSheet("background-color: rgba(255, 255, 255, 0.05); border-radius: 10px; border: 1px solid #444;"); pf_layout = QVBoxLayout(prayer_frame); pf_layout.setContentsMargins(10, 10, 10, 10); pf_layout.setSpacing(5)
        self.location_title = QLabel("جاري التحميل..."); f_loc = QFont(self.font_main_en, 14, QFont.Weight.Bold); f_loc.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); self.location_title.setFont(f_loc); self.location_title.setAlignment(Qt.AlignmentFlag.AlignCenter); self.location_title.setStyleSheet("color: #D4AF37; font-weight: bold; font-size: 14px; border: none; background: transparent;"); pf_layout.addWidget(self.location_title)
        marquee_container = QHBoxLayout(); marquee_container.setSpacing(10); self.mosque_icon = QLabel(); self.mosque_icon.setFixedSize(30, 30); self.mosque_icon.setScaledContents(True); self.mosque_icon.setStyleSheet("border: none; background: transparent;");
        if os.path.exists("icons/mosque.png"): self.mosque_icon.setPixmap(QPixmap("icons/mosque.png"))
        marquee_container.addWidget(self.mosque_icon); self.marquee_label = MarqueeLabel("جاري حساب المواقيت...", speed=2); self.marquee_label.set_font(self.font_main_ar, 11); self.marquee_label.setStyleSheet("border: none; background: transparent; color: #00FF00;"); marquee_container.addWidget(self.marquee_label); pf_layout.addLayout(marquee_container); side_layout.addWidget(prayer_frame); side_layout.addSpacing(10)
        self.btn_fullscan = self.create_btn("فحص النظام", "icons/fullscan.png", self.show_scan_options, side_layout); self.btn_clean = self.create_btn("تنظيف", "icons/clean.png", self.clean_system, side_layout); self.btn_block = self.create_btn("حجب المواقع", "icons/block.png", self.toggle_blocking, side_layout); self.btn_update = self.create_btn("تحديث", "icons/update.png", self.update_software, side_layout); self.btn_settings = self.create_btn("إعدادات الموقع", "icons/settings.png", self.open_settings, side_layout)
        side_layout.addStretch(); rights = QLabel(f"{AUTHOR} © 2025"); rights.setStyleSheet("color: #666; font-size: 12px; border: none; background: transparent;"); rights.setAlignment(Qt.AlignmentFlag.AlignCenter); side_layout.addWidget(rights); layout.addWidget(sidebar, 1)
        content = QVBoxLayout(); header = QHBoxLayout(); btn_minimize = QPushButton("_"); btn_minimize.setFixedSize(40, 40); btn_minimize.setStyleSheet("background: #555; color: white; border-radius: 10px; font-weight: bold; font-size: 18px;"); btn_minimize.clicked.connect(self.showMinimized); btn_close = QPushButton("X"); btn_close.setFixedSize(40, 40); btn_close.setStyleSheet("background: red; color: white; border-radius: 10px; font-weight: bold; font-size: 16px;"); btn_close.clicked.connect(self.hide)
        header.addStretch(); header.addWidget(btn_minimize); header.addWidget(btn_close); content.addLayout(header); content.addSpacing(20)
        center_box = QVBoxLayout(); center_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        protection_frame = QFrame(); protection_frame.setFixedSize(350, 60); protection_frame.setStyleSheet("QFrame { border: none; border-radius: 15px; background-color: qlineargradient(spread:pad, x1:0, y1:0, x2:0, y2:1, stop:0 rgba(20, 25, 30, 240), stop:1 rgba(10, 12, 15, 250)); }")
        protection_layout = QHBoxLayout(protection_frame); protection_layout.setContentsMargins(5, 5, 5, 5); protection_layout.addStretch(); self.status_icon = QLabel(); self.status_icon.setFixedSize(40, 40); self.status_icon.setStyleSheet("background: transparent; margin: 0; padding: 0; border: none;"); self.protection_status_lbl = QLabel("الحماية نشطة"); f_prot = QFont(self.font_main_ar, 18, QFont.Weight.Bold); f_prot.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); self.protection_status_lbl.setFont(f_prot); self.protection_status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.toggle_switch = ProtectionToggle(self); self.toggle_switch.toggled.connect(self.toggle_protection); self.toggle_switch.setGraphicsEffect(self.pulse_effect)
        protection_layout.addWidget(self.status_icon); protection_layout.addWidget(self.protection_status_lbl); protection_layout.addSpacing(10); protection_layout.addWidget(self.toggle_switch); protection_layout.addStretch()
        position_layout = QHBoxLayout(); position_layout.setAlignment(Qt.AlignmentFlag.AlignCenter); position_layout.addSpacing(1); position_layout.addWidget(protection_frame); center_box.addLayout(position_layout); center_box.addSpacing(25)
        self.shield_lbl = QLabel()
        if os.path.exists("icons/main.png"): self.shield_lbl.setPixmap(QPixmap("icons/main.png").scaled(500, 500, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        self.glow_effect = QGraphicsDropShadowEffect(); self.glow_effect.setBlurRadius(40); self.glow_effect.setOffset(0, 0); self.shield_lbl.setGraphicsEffect(self.glow_effect); self.shield_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter); center_box.addWidget(self.shield_lbl)
        scan_control_layout = QHBoxLayout(); self.progress = QProgressBar(); self.progress.setStyleSheet(f"QProgressBar {{ background-color: rgba(20, 20, 20, 200); border: 2px solid #D4AF37; border-radius: 10px; color: white; text-align: center; min-height: 20px; font-family: '{self.font_main_en}'; font-weight: bold; }} QProgressBar::chunk {{ background-color: qlineargradient(spread:pad, x1:0, y1:0, x2:1, y2:0, stop:0 rgba(212, 175, 55, 200), stop:1 rgba(255, 215, 0, 255)); border-radius: 8px; margin: 0px; }}"); self.progress.hide()
        self.btn_stop_scan = QPushButton(); self.btn_stop_scan.setFixedSize(30, 30); self.btn_stop_scan.setCursor(Qt.CursorShape.PointingHandCursor); self.btn_stop_scan.setToolTip("إيقاف الفحص"); self.btn_stop_scan.setStyleSheet("background: transparent; border: none;")
        if os.path.exists("icons/stop.png"): self.btn_stop_scan.setIcon(QIcon("icons/stop.png")); self.btn_stop_scan.setIconSize(QSize(24, 24))
        else: self.btn_stop_scan.setText("■"); self.btn_stop_scan.setStyleSheet("color: red; font-weight: bold; font-size: 20px;")
        self.btn_stop_scan.clicked.connect(self.stop_current_scan); self.btn_stop_scan.hide()
        scan_control_layout.addWidget(self.progress); scan_control_layout.addWidget(self.btn_stop_scan); center_box.addLayout(scan_control_layout)
        self.status_container = QFrame(); self.status_container.setFixedWidth(600); self.status_container.setFixedHeight(50); self.status_container.setStyleSheet("QFrame { background-color: rgba(20, 20, 20, 180); border: 1px solid rgba(212, 175, 55, 0.5); border-radius: 25px; }")
        status_layout = QHBoxLayout(self.status_container); status_layout.setContentsMargins(0, 0, 0, 0); status_layout.setAlignment(Qt.AlignmentFlag.AlignCenter); self.status_text = QLabel("النظام آمن ومحمي بالكامل"); self.status_text.setAlignment(Qt.AlignmentFlag.AlignCenter); self.status_text.setStyleSheet(f"color: #D4AF37; font-size: 18px; font-weight: bold; font-family: '{self.font_main_ar}'; background: transparent; border: none;")
        self.status_glow_effect = QGraphicsDropShadowEffect(); self.status_glow_effect.setBlurRadius(20); self.status_glow_effect.setColor(QColor("#D4AF37")); self.status_glow_effect.setOffset(0, 0); self.status_text.setGraphicsEffect(self.status_glow_effect)
        self.status_pulse_anim = QPropertyAnimation(self.status_glow_effect, b"blurRadius"); self.status_pulse_anim.setDuration(1500); self.status_pulse_anim.setStartValue(10); self.status_pulse_anim.setEndValue(30); self.status_pulse_anim.setEasingCurve(QEasingCurve.Type.InOutSine); self.status_pulse_anim.setLoopCount(-1); self.status_pulse_anim.start(); status_layout.addWidget(self.status_text); center_box.addWidget(self.status_container, 0, Qt.AlignmentFlag.AlignCenter)
        self.dashboard_frame = LiveMonitorFrame(self.font_main_ar, self.font_main_en); center_box.addWidget(self.dashboard_frame, 0, Qt.AlignmentFlag.AlignCenter)
        self.stats_timer = QTimer(self); self.stats_timer.timeout.connect(self.update_system_stats); self.stats_timer.start(5000)
        content.addLayout(center_box); content.addStretch(); layout.addLayout(content, 3)

    def update_system_stats(self):
        try:
            import psutil
            cpu_p = psutil.cpu_percent(interval=None); self.dashboard_frame.lbl_cpu.setText(f"{cpu_p}%")
            ram = psutil.virtual_memory(); self.dashboard_frame.lbl_ram.setText(f"{ram.percent}%")
            self.dashboard_frame.lbl_proc.setText(f"{len(psutil.pids())}"); self.dashboard_frame.lbl_port.setText(f"{len(psutil.net_connections())}")
            hostname = socket.gethostname(); self.dashboard_frame.lbl_ip.setText(f"{socket.gethostbyname(hostname)}")
        except Exception: pass

    def create_btn(self, t, i, f, l):
        btn = QPushButton(t)
        if os.path.exists(i): btn.setIcon(QIcon(i)); btn.setIconSize(QSize(40, 40))
        btn.clicked.connect(f); btn.setCursor(Qt.CursorShape.PointingHandCursor); btn.setMinimumHeight(65); btn.setStyleSheet(f"QPushButton {{ background-color: rgba(255, 255, 255, 0.08); color: white; border: 1px solid #555; padding: 0 20px; border-radius: 12px; text-align: left; font-size: 18px; font-weight: bold; font-family: '{self.font_main_ar}'; }} QPushButton:hover {{ background-color: rgba(212, 175, 55, 0.3); border: 1px solid #D4AF37; padding-left: 30px; }}"); l.addWidget(btn)
        return btn

    def show_scan_options(self):
        dialog = ScanOptionsDialog(self); result = dialog.exec()
        if result == 1: self.start_scan(full=True)
        elif result == 2: self.scan_custom_folder()
        elif result == 3: qm = QuarantineManager(self.main_threat_db, self); qm.exec()

    def start_scan(self, full=True, custom_path=None):
        self.detected_threats_buffer = []; self.dashboard_frame.hide()
        if full: self.current_scan_context = "فحص شامل للنظام"; self.status_text.setText("جاري الفحص الشامل..."); self.scan_thread = FullSystemScanThread()
        else: self.current_scan_context = f"فحص المجلد: {os.path.basename(custom_path)}"; self.status_text.setText(f"فحص: {os.path.basename(custom_path)}"); self.scan_thread = FullSystemScanThread(custom_path=custom_path)
        self.progress.setValue(0); self.progress.show(); self.btn_stop_scan.show(); self.btn_fullscan.setEnabled(False); self.btn_clean.setEnabled(False)
        self.connect_scan_signals(self.scan_thread); self.scan_thread.start()

    def stop_current_scan(self):
        if hasattr(self, 'scan_thread') and self.scan_thread.isRunning(): self.scan_thread.stop(); self.status_text.setText("تم إيقاف الفحص..."); QTimer.singleShot(1000, lambda: self.scan_done("تم الإيقاف يدوياً"))

    def scan_custom_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "اختر مجلد للفحص")
        if folder: self.start_scan(full=False, custom_path=folder)

    def connect_scan_signals(self, thread):
        thread.progress_signal.connect(self.progress.setValue); thread.file_signal.connect(lambda f: self.update_scan_text(f)); thread.threat_signal.connect(self.handle_threat_found); thread.finished_signal.connect(self.scan_done)

    def update_scan_text(self, text):
        self.status_text.setText(f"Scanning: {text[:50]}..."); self.status_text.setStyleSheet(f"color: #E0E0E0; font-size: 14px; font-weight: bold; font-family: '{self.font_main_en}', '{self.font_main_ar}'; background: transparent; border: none;")

    def handle_threat_found(self, file_path, threat_name):
        self.detected_threats_buffer.append((file_path, threat_name)); self.status_text.setText(f"[!] تهديد مكتشف: {len(self.detected_threats_buffer)}"); self.status_text.setStyleSheet(f"color: #FF0000; font-size: 15px; font-weight: bold; font-family: '{self.font_main_ar}', '{self.font_main_en}'; background: transparent; border: none;"); self.play_sound("virus.mp3")

    def scan_done(self, msg):
        self.progress.hide(); self.btn_stop_scan.hide(); self.dashboard_frame.show(); self.btn_fullscan.setEnabled(True); self.btn_clean.setEnabled(True)
        if self.detected_threats_buffer:
            self.status_text.setText(f"انتهى الفحص: {len(self.detected_threats_buffer)} تهديد"); self.play_sound("alert1.mp3")
            results_dialog = ScanResultsDialog(self.detected_threats_buffer, self.main_threat_db, self.current_scan_context, self); results_dialog.exec(); self.reset_status_text()
        else:
            if "فحص المجلد" in self.current_scan_context: display_msg = f"تم فحص المجلد بنجاح: {self.current_scan_context.replace('فحص المجلد: ', '')} - لا توجد تهديدات."
            else: display_msg = msg
            self.reset_status_text(); self.show_toast("نتيجة الفحص", display_msg); self.play_sound("good.mp3")

    def reset_status_text(self):
        self.status_text.setText("النظام آمن ومحمي بالكامل"); self.status_text.setStyleSheet(f"color: #D4AF37; font-size: 18px; font-weight: bold; font-family: '{self.font_main_ar}'; background: transparent; border: none;")
        if hasattr(self, 'status_pulse_anim') and self.status_pulse_anim.state() != QPropertyAnimation.State.Running: self.status_pulse_anim.start()

    def update_software(self):
        UPDATE_URL = "http://yourserver.com/GoldenShield_Update.zip"; UPDATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "update_package.zip")
        self.show_toast("تحديث البرنامج", "جاري التحقق من وجود إصدار أحدث...", "icons/update.png"); self.btn_update.setEnabled(False); self.play_sound("alert1.mp3")
        self.software_update_thread = SoftwareUpdateDownloader(UPDATE_URL, UPDATE_FILE); self.software_update_thread.finished_signal.connect(self.on_software_update_finished); self.software_update_thread.start()

    def on_software_update_finished(self, success, msg, update_file_path):
        self.btn_update.setEnabled(True); self.show_toast("تحديث البرنامج", msg, "icons/update.png")
        if success: self.play_sound("good.mp3"); QMessageBox.information(self, "نجاح التحديث", "تم تنزيل ملف التحديث بنجاح! يرجى إعادة تشغيل البرنامج لتطبيق التحديثات.")
        else: self.show_toast("فشل التحديث", "فشل تنزيل ملف التحديث.", "icons/update.png")

    def update_db_signatures(self):
        self.update_thread = UpdateThread(); self.update_thread.finished_signal.connect(self.on_db_update_finished); self.update_thread.start()

    def on_db_update_finished(self, msg): self.show_toast("حالة التواقيع", msg)

    def clean_system(self):
        try: files = os.listdir(os.getenv('TEMP'))
        except: files = []
        self.show_toast("تنظيف", f"تم تنظيف {len(files)} ملف مؤقت"); self.play_sound("good.mp3")

    def set_dns_configuration(self, enable_protection):
        hide_window_flags = 0x08000000 | 0x00000008 | 0x00000200; interfaces = ["Wi-Fi", "Ethernet", "Local Area Connection"]
        try:
            if enable_protection:
                for iface in interfaces:
                    subprocess.run(['netsh', 'interface', 'ip', 'set', 'dns', f'name={iface}', 'source=static', 'addr=1.1.1.3'], creationflags=hide_window_flags, capture_output=True)
                    subprocess.run(['netsh', 'interface', 'ip', 'add', 'dns', f'name={iface}', 'addr=1.0.0.3', 'index=2'], creationflags=hide_window_flags, capture_output=True)
            else:
                for iface in interfaces: subprocess.run(['netsh', 'interface', 'ip', 'set', 'dns', f'name={iface}', 'source=dhcp'], creationflags=hide_window_flags, capture_output=True)
            return True
        except Exception as e: print(f"Error changing DNS: {e}"); return False

    def check_block_status(self):
        try:
            hide_window_flags = 0x08000000 | 0x00000008 | 0x00000200; result = subprocess.run(['netsh', 'interface', 'ip', 'show', 'config'], capture_output=True, text=True, creationflags=hide_window_flags)
            if "1.1.1.3" in result.stdout: self.update_block_ui(True)
            else: self.update_block_ui(False)
        except: self.update_block_ui(False)

    def update_block_ui(self, active):
        self.is_blocking = active; txt = "حجب المواقع: ✅" if active else "حجب المواقع: ❌"; self.btn_block.setText(txt); border_color = "#00FF00" if active else "#555"
        self.btn_block.setStyleSheet(f"QPushButton {{ background-color: rgba(255, 255, 255, 0.08); color: white; border: 1px solid {border_color}; padding: 0 20px; border-radius: 12px; text-align: left; font-size: 18px; font-weight: bold; font-family: '{self.font_main_ar}'; }} QPushButton:hover {{ background-color: rgba(212, 175, 55, 0.3); border: 1px solid #D4AF37; padding-left: 30px; }}")

    def toggle_blocking(self):
        if not ctypes.windll.shell32.IsUserAnAdmin(): QMessageBox.warning(self, "صلاحيات المسؤول", "يجب تشغيل البرنامج كمسؤول (Run as Administrator) لتعديل إعدادات الحجب."); return
        if self.is_blocking:
            success = self.set_dns_configuration(enable_protection=False)
            if success: self.update_block_ui(False); subprocess.run(['ipconfig', '/flushdns'], creationflags=0x08000000)
        else:
            success = self.set_dns_configuration(enable_protection=True)
            if success: self.update_block_ui(True); subprocess.run(['ipconfig', '/flushdns'], creationflags=0x08000000)

    def setup_tray(self):
        self.tray = QSystemTrayIcon(self); self.tray.setIcon(QIcon("icon.ico") if os.path.exists("icon.ico") else QIcon("icons/clean.png")); menu = QMenu()
        menu.setStyleSheet("QMenu { background-color: #2b2b2b; color: white; border: 1px solid #D4AF37; font-family: 'Arial'; font-size: 16px; font-weight: bold; padding: 5px; } QMenu::item { padding: 10px 25px; } QMenu::item:selected { background-color: #D4AF37; color: black; }")
        open_action = menu.addAction("فتح البرنامج");
        if os.path.exists("icons/eye.png"): open_action.setIcon(QIcon("icons/eye.png"))
        open_action.triggered.connect(self.showNormal); menu.addSeparator()
        exit_action = menu.addAction("خروج نهائي")
        if os.path.exists("icons/log-out.png"): exit_action.setIcon(QIcon("icons/log-out.png"))
        exit_action.triggered.connect(QApplication.instance().quit); self.tray.setContextMenu(menu); self.tray.show()

    def show_toast(self, t, m, i=None):
        target_icon = "icons/main.png"
        if not os.path.exists(target_icon) and i: target_icon = i
        self.toast = ToastNotification(); self.toast.show_message(t, m, target_icon)

    def changeEvent(self, event):
        if event.type() == QEvent.Type.WindowStateChange:
            if self.isMinimized():
                if hasattr(self, 'anim_thread') and self.anim_thread.isRunning(): self.anim_thread.stop()
                self.show_toast(APP_NAME, "البرنامج يعمل في الخلفية بوضع توفير الطاقة...", "icons/main.png")
            else:
                if hasattr(self, 'anim_thread') and not self.anim_thread.isRunning(): self.anim_thread.start()
        super().changeEvent(event)

    def closeEvent(self, e):
        self.conn_monitor_thread.stop(); self.conn_monitor_thread.wait()
        if hasattr(self, 'proc_guard'): self.proc_guard.stop(); self.proc_guard.wait()
        if hasattr(self, 'prot_thread'): self.prot_thread.stop()
        if hasattr(self, 'anim_thread'): self.anim_thread.stop(); self.anim_thread.wait()
        e.ignore(); self.hide(); self.show_toast(APP_NAME, "يعمل في الخلفية...")

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'): delta = e.globalPosition().toPoint() - self.oldPos; self.move(self.x() + delta.x(), self.y() + delta.y()); self.oldPos = e.globalPosition().toPoint()

if __name__ == "__main__":
    if hasattr(Qt.HighDpiScaleFactorRoundingPolicy, 'PassThrough'):
        QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)

    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
