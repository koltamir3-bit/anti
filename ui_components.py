import os
import random
import math
from PyQt6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFrame,
                             QGraphicsOpacityEffect, QMessageBox, QDialog, QLineEdit, QFormLayout,
                             QGraphicsDropShadowEffect, QListWidget, QListWidgetItem, QProgressBar, QFileDialog)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QPropertyAnimation, QEasingCurve, QPoint, QSize
from PyQt6.QtGui import QIcon, QFont, QColor, QPainter, QPen, QLinearGradient, QPixmap, QBrush, QFontMetrics

try:
    from memory_profiler import profile
except ImportError:
    def profile(func):
        return func
    pass

SUSPICIOUS_PORTS = {
    4444: "Metasploit",
    6667: "IRC/Trojans",
    8080: "Proxy/C2",
    31337: "Back Orifice",
    4711: "Android Debug Bridge (ADB)"
}

class TypewriterLabel(QLabel):
    def __init__(self, text, parent=None):
        super().__init__("", parent)
        self.full_text = text
        self.current_idx = 0
        self.cursor_state = True

        self.type_timer = QTimer(self)
        self.type_timer.timeout.connect(self._type_step)
        self.type_timer.start(50)

        self.blink_timer = QTimer(self)
        self.blink_timer.timeout.connect(self._blink_cursor)
        self.blink_timer.start(500)

    def _type_step(self):
        self.current_idx += 1
        displayed_text = self.full_text[:self.current_idx]
        self.setText(displayed_text + ("_" if self.cursor_state else ""))

        if self.current_idx > len(self.full_text) + 20:
            self.current_idx = 0

    def _blink_cursor(self):
        self.cursor_state = not self.cursor_state
        if self.current_idx >= len(self.full_text):
             self.setText(self.full_text + ("_" if self.cursor_state else ""))

class FlippingIcon(QLabel):
    def __init__(self, icon_path, parent=None):
        super().__init__(parent)
        self.setFixedSize(30, 30)
        self.setStyleSheet("background: transparent; border: none;")
        self.original_pixmap = QPixmap(icon_path).scaled(24, 24, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
        self.angle = 0

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._animate)
        self.timer.start(50)

    def _animate(self):
        self.angle += 10
        if self.angle >= 360: self.angle = 0
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        scale_x = math.cos(math.radians(self.angle))
        painter.translate(self.width() / 2, self.height() / 2)
        painter.scale(scale_x, 1.0)
        painter.translate(-self.width() / 2, -self.height() / 2)
        x = (self.width() - self.original_pixmap.width()) // 2
        y = (self.height() - self.original_pixmap.height()) // 2
        painter.drawPixmap(x, y, self.original_pixmap)

class LiveMonitorFrame(QFrame):
    def __init__(self, font_ar, font_en, parent=None):
        super().__init__(parent)
        self.font_ar = font_ar
        self.font_en = font_en
        self.scan_y = 0
        self.scan_speed = 2
        self.animations = []
        self.effects = []
        self.setup_ui()
        self.anim_timer = QTimer(self)
        self.anim_timer.timeout.connect(self.animate_scan)
        self.anim_timer.start(50)

    def setup_ui(self):
        self.setFixedWidth(680)
        self.setFixedHeight(130)
        self.setStyleSheet("QFrame { background-color: rgba(5, 15, 10, 240); border: 1px solid #00FF00; border-radius: 12px; }")
        main_layout = QVBoxLayout(self); main_layout.setContentsMargins(15, 5, 15, 5); main_layout.setSpacing(2)
        header_layout = QHBoxLayout(); header_layout.setSpacing(5); header_layout.addStretch()
        if os.path.exists("icons/terminal.png"):
            self.flip_icon = FlippingIcon("icons/terminal.png")
            header_layout.addWidget(self.flip_icon)
        self.title_lbl = TypewriterLabel("مراقب النظام الحي")
        f_title = QFont(self.font_ar, 12, QFont.Weight.Bold); f_title.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
        self.title_lbl.setFont(f_title)
        self.title_lbl.setStyleSheet("color: #00FF00; background: transparent; border: none;")
        self.title_lbl.setFixedWidth(180)
        self.title_lbl.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header_layout.addWidget(self.title_lbl); header_layout.addStretch(); main_layout.addLayout(header_layout)
        stats_layout = QHBoxLayout(); stats_layout.setSpacing(10); stats_layout.setContentsMargins(5, 0, 5, 5)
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
        line = QFrame(); line.setFrameShape(QFrame.Shape.VLine); line.setFrameShadow(QFrame.Shadow.Sunken)
        line.setFixedHeight(30); line.setStyleSheet("background-color: rgba(0, 255, 0, 50); border: none; width: 1px;")
        layout.addWidget(line)

    def add_stat_item(self, layout, icon_name, title_text, init_val, is_ip=False):
        item_widget = QWidget(); item_widget.setStyleSheet("background: transparent; border: none;")
        v_layout = QVBoxLayout(item_widget); v_layout.setContentsMargins(0, 0, 0, 0); v_layout.setSpacing(2); v_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl = QLabel(); icon_lbl.setFixedSize(24, 24); icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if os.path.exists(f"icons/{icon_name}"):
            pix = QPixmap(f"icons/{icon_name}").scaled(20, 20, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            icon_lbl.setPixmap(pix)
        opacity_effect = QGraphicsOpacityEffect(icon_lbl); icon_lbl.setGraphicsEffect(opacity_effect); self.effects.append(opacity_effect)
        anim = QPropertyAnimation(opacity_effect, b"opacity"); anim.setDuration(1500 + random.randint(0, 500)); anim.setStartValue(0.4)
        anim.setEndValue(1.0); anim.setEasingCurve(QEasingCurve.Type.InOutSine); anim.setLoopCount(-1); anim.start(); self.animations.append(anim)
        v_layout.addWidget(icon_lbl, 0, Qt.AlignmentFlag.AlignCenter)
        text_container = QWidget(); t_layout = QVBoxLayout(text_container); t_layout.setContentsMargins(0, 0, 0, 0); t_layout.setSpacing(0)
        f_ar = QFont(self.font_ar, 11); f_ar.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); f_ar.setHintingPreference(QFont.HintingPreference.PreferFullHinting)
        title_lbl = QLabel(title_text); title_lbl.setFont(f_ar); title_lbl.setStyleSheet("color: #AAAAAA;"); title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter); t_layout.addWidget(title_lbl)
        font_size = 11 if is_ip else 13
        f_en = QFont(self.font_en, font_size, QFont.Weight.Bold); f_en.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); f_en.setHintingPreference(QFont.HintingPreference.PreferFullHinting)
        val_lbl = QLabel(init_val); val_lbl.setFont(f_en); val_lbl.setStyleSheet("color: #00FFFF;"); val_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter); t_layout.addWidget(val_lbl)
        v_layout.addWidget(text_container); layout.addWidget(item_widget)
        return val_lbl

    def animate_scan(self):
        self.scan_y += self.scan_speed
        if self.scan_y > self.height(): self.scan_y = -20
        self.update()

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self); painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        grad = QLinearGradient(0, self.scan_y, 0, self.scan_y + 20); grad.setColorAt(0, QColor(0, 255, 0, 0)); grad.setColorAt(0.5, QColor(0, 255, 0, 40)); grad.setColorAt(1, QColor(0, 255, 0, 0))
        painter.fillRect(0, self.scan_y, self.width(), 20, grad)

class ProtectionToggle(QPushButton):
    toggled = pyqtSignal(bool)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(50, 24); self.setCheckable(True); self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet("QPushButton { border: none; border-radius: 12px; background-color: transparent; padding: 0; } QPushButton:checked { background-color: transparent; }")
        self.clicked.connect(self._emit_toggled)

    def _emit_toggled(self):
        self.toggled.emit(self.isChecked())
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self); painter.setRenderHint(QPainter.RenderHint.Antialiasing, True); painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        rect = self.rect(); radius = rect.height() / 2
        painter.setBrush(QBrush(QColor("#00AA00")) if self.isChecked() else QBrush(QColor("#555555"))); painter.setPen(Qt.PenStyle.NoPen); painter.drawRoundedRect(rect, radius, radius)
        painter.setBrush(QBrush(QColor(255, 255, 255))); painter.setPen(QPen(QColor(0, 0, 0, 80), 1))
        if self.isChecked():
            circle_x = rect.width() - radius - 1
            painter.drawEllipse(int(circle_x - radius + 1), int(rect.center().y() - radius + 1), int(rect.height() - 2), int(rect.height() - 2))
        else:
            circle_x = radius + 1
            painter.drawEllipse(int(circle_x - radius + 1), int(rect.center().y() - radius + 1), int(rect.height() - 2), int(rect.height() - 2))

class MarqueeLabel(QWidget):
    def __init__(self, text="", speed=2, parent=None):
        super().__init__(parent)
        self.text = text; self.speed = speed; self.offset = -500; self.setFixedHeight(35)
        self.timer = QTimer(self); self.timer.timeout.connect(self.update_position); self.timer.start(40)
        self.setStyleSheet("background: transparent;"); self.current_font = QFont("Arial", 12)

    def set_text(self, text):
        self.text = text; fm = QFontMetrics(self.current_font); self.offset = -fm.horizontalAdvance(self.text) - 20; self.update()

    def set_font(self, font_family, size):
        f = QFont(font_family, size, QFont.Weight.Bold); f.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality); self.current_font = f; self.setFont(f)

    def update_position(self):
        self.offset += self.speed
        if self.offset > self.width(): fm = QFontMetrics(self.current_font); self.offset = -fm.horizontalAdvance(self.text)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self); painter.setRenderHint(QPainter.RenderHint.Antialiasing, True); painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True); painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        painter.setPen(QColor("#00FF00")); painter.setFont(self.current_font); fm = QFontMetrics(self.current_font)
        x = self.offset; y = (self.height() + fm.ascent() - fm.descent()) // 2; painter.drawText(int(x), int(y), self.text)

class ScanResultsDialog(QDialog):
    def __init__(self, threats_list, engine, scan_title="نتائج الفحص", parent=None):
        super().__init__(parent); self.setWindowTitle(scan_title); self.setFixedSize(600, 500); self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.threats = threats_list; self.engine = engine
        self.setStyleSheet("""QDialog { background-color: #0f1219; border: 2px solid #ff0000; border-radius: 15px; } QLabel { color: white; font-family: 'Noto Kufi Arabic'; } QListWidget { background-color: rgba(20, 20, 20, 0.8); color: #ffcccc; border: 1px solid #555; border-radius: 10px; font-size: 14px; font-family: 'Noto Kufi Arabic'; } QListWidget::item { padding: 10px; border-bottom: 1px solid #333; } QListWidget::item:selected { background-color: rgba(255, 0, 0, 0.2); border: 1px solid #ff0000; } QPushButton { background-color: #333; color: white; border: 1px solid #555; padding: 10px; border-radius: 8px; font-weight: bold; font-family: 'Noto Kufi Arabic'; } QPushButton:hover { background-color: #555; } QPushButton#Delete { background-color: #880000; border: 1px solid #ff0000; } QPushButton#Delete:hover { background-color: #aa0000; } QPushButton#Close { background-color: #444; }""")
        layout = QVBoxLayout(self); layout.setContentsMargins(20, 20, 20, 20)
        header = QLabel(f"⚠️ {scan_title}"); header.setAlignment(Qt.AlignmentFlag.AlignCenter); header.setStyleSheet("font-size: 22px; font-weight: bold; color: #ff0000; margin-bottom: 5px;"); layout.addWidget(header)
        sub_header = QLabel(f"تم العثور على {len(self.threats)} تهديد/فيروس"); sub_header.setAlignment(Qt.AlignmentFlag.AlignCenter); sub_header.setStyleSheet("font-size: 16px; color: #ff5555; margin-bottom: 10px;"); layout.addWidget(sub_header)
        self.list_widget = QListWidget(); self.populate_list(); layout.addWidget(self.list_widget)
        btn_layout = QHBoxLayout()
        self.btn_delete_all = QPushButton("حذف الكل"); self.btn_delete_all.setObjectName("Delete"); self.btn_delete_all.clicked.connect(self.delete_all_threats)
        self.btn_delete_sel = QPushButton("حذف المحدد"); self.btn_delete_sel.clicked.connect(self.delete_selected)
        self.btn_close = QPushButton("إغلاق / تجاهل"); self.btn_close.setObjectName("Close"); self.btn_close.clicked.connect(self.accept)
        btn_layout.addWidget(self.btn_delete_all); btn_layout.addWidget(self.btn_delete_sel); btn_layout.addWidget(self.btn_close)
        layout.addLayout(btn_layout)

    def populate_list(self):
        self.list_widget.clear()
        for path, name in self.threats:
            if os.path.exists(path):
                display_text = f"{os.path.basename(path)}\nنوع التهديد: {name}\nالمسار: {path}"
                item = QListWidgetItem(display_text); item.setData(Qt.ItemDataRole.UserRole, path)
                if os.path.exists("icons/found.png"): item.setIcon(QIcon("icons/found.png"))
                else: item.setIcon(QIcon("icons/malware.png"))
                self.list_widget.addItem(item)

    def delete_all_threats(self):
        reply = QMessageBox.warning(self, "تحذير", "سيتم حذف جميع الملفات المكتشفة نهائياً. هل أنت متأكد؟", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            for i in range(self.list_widget.count()):
                item = self.list_widget.item(i); path = item.data(Qt.ItemDataRole.UserRole); self.engine.delete_file(path)
            QMessageBox.information(self, "تم", "تمت عملية الحذف."); self.list_widget.clear(); self.threats.clear(); self.accept()

    def delete_selected(self):
        item = self.list_widget.currentItem()
        if not item: return
        path = item.data(Qt.ItemDataRole.UserRole)
        success, msg = self.engine.delete_file(path)
        if success: row = self.list_widget.row(item); self.list_widget.takeItem(row); self.threats = [t for t in self.threats if t[0] != path]
        else: QMessageBox.warning(self, "خطأ", msg)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'): delta = e.globalPosition().toPoint() - self.oldPos; self.move(self.x() + delta.x(), self.y() + delta.y()); self.oldPos = e.globalPosition().toPoint()

class SettingsDialog(QDialog):
    def __init__(self, parent=None, current_country="", current_city=""):
        super().__init__(parent); self.setWindowTitle("إعدادات الموقع"); self.setFixedSize(450, 280); self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setStyleSheet("""QDialog { background-color: #0f1219; border: 2px solid #D4AF37; border-radius: 10px; } QLabel { color: #D4AF37; font-family: 'Noto Kufi Arabic'; font-size: 16px; font-weight: bold; } QLineEdit { background-color: #222; color: white; border: 1px solid #555; padding: 6px; min-height: 35px; border-radius: 5px; font-size: 16px; font-family: 'Ubuntu', sans-serif; font-weight: bold; } QLineEdit:focus { border: 1px solid #D4AF37; background-color: #333; } QPushButton { background-color: #D4AF37; color: black; border-radius: 5px; padding: 12px 25px; font-weight: bold; font-size: 14px; font-family: 'Noto Kufi Arabic'; } QPushButton:hover { background-color: #ffe680; } QPushButton#CancelBtn { background-color: #444; color: white; } QPushButton#CancelBtn:hover { background-color: #666; }""")
        layout = QVBoxLayout(self); layout.setContentsMargins(25, 25, 25, 25); header = QLabel("إعدادات المنطقة (لحساب الإحداثيات)"); header.setAlignment(Qt.AlignmentFlag.AlignCenter); header.setStyleSheet("font-size: 20px; margin-bottom: 15px; color: white; font-weight: bold;"); layout.addWidget(header)
        form = QFormLayout(); form.setSpacing(20); self.country_input = QLineEdit(current_country); self.city_input = QLineEdit(current_city); form.addRow("الدولة:", self.country_input); form.addRow("المدينة:", self.city_input); layout.addLayout(form); layout.addSpacing(25)
        btn_layout = QHBoxLayout(); save_btn = QPushButton("جلب الإحداثيات والحفظ"); cancel_btn = QPushButton("إلغاء"); cancel_btn.setObjectName("CancelBtn"); save_btn.clicked.connect(self.accept); cancel_btn.clicked.connect(self.reject); btn_layout.addWidget(cancel_btn); btn_layout.addWidget(save_btn); layout.addLayout(btn_layout)
    def get_data(self): return self.country_input.text().strip(), self.city_input.text().strip()
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'): delta = e.globalPosition().toPoint() - self.oldPos; self.move(self.x() + delta.x(), self.y() + delta.y()); self.oldPos = e.globalPosition().toPoint()

class VirusActionDialog(QDialog):
    def __init__(self, file_path, threat_name, parent=None):
        super().__init__(parent); self.setWindowTitle("⚠️ تنبيه اتصال مشبوه"); self.setFixedSize(500, 300); self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog | Qt.WindowType.WindowStaysOnTopHint)
        self.setStyleSheet("""QDialog { background-color: #1a0505; border: 3px solid #D4AF37; border-radius: 15px; } QLabel { color: white; font-size: 14px; font-family: 'Noto Kufi Arabic'; } QLabel#Header { color: #ff0000; font-size: 20px; font-weight: bold; } QPushButton { border-radius: 8px; padding: 10px; font-weight: bold; font-size: 14px; color: white; font-family: 'Noto Kufi Arabic'; } QPushButton#Allow { background-color: #008000; } QPushButton#Deny { background-color: #ff0000; }""")
        layout = QVBoxLayout(self); layout.setContentsMargins(30, 30, 30, 30); layout.addWidget(QLabel("☠️", alignment=Qt.AlignmentFlag.AlignCenter)); head = QLabel("تم اكتشاف ملف ضار!"); head.setObjectName("Header"); layout.addWidget(head)
        info = QLabel(f"نوع التهديد: {threat_name}\nالملف: {os.path.basename(file_path)}"); info.setAlignment(Qt.AlignmentFlag.AlignCenter); layout.addWidget(info); layout.addSpacing(20)
        btn_layout = QHBoxLayout(); btn_q = QPushButton("حجر صحي"); btn_q.setObjectName("Quarantine"); btn_d = QPushButton("حذف نهائي"); btn_d.setObjectName("Delete"); btn_i = QPushButton("تجاهل"); btn_i.setObjectName("Ignore")
        btn_q.clicked.connect(lambda: self.done(1)); btn_d.clicked.connect(lambda: self.done(2)); btn_i.clicked.connect(lambda: self.done(0))
        btn_layout.addWidget(btn_q); btn_layout.addWidget(btn_d); btn_layout.addWidget(btn_i); layout.addLayout(btn_layout)

class ScanOptionsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent); self.setWindowTitle("خيارات الفحص"); self.setFixedSize(400, 400); self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setStyleSheet("""QDialog { background-color: #0f1219; border: 2px solid #D4AF37; border-radius: 15px; } QLabel { color: white; font-size: 18px; font-weight: bold; font-family: 'Noto Kufi Arabic'; } QPushButton { background-color: rgba(255, 255, 255, 0.08); color: white; border: 1px solid #555; border-radius: 10px; padding: 15px; font-size: 15px; font-weight: bold; font-family: 'Noto Kufi Arabic'; text-align: center; } QPushButton:hover { background-color: rgba(212, 175, 55, 0.2); border: 1px solid #D4AF37; } QPushButton#CancelBtn { background-color: #3a0000; border: 1px solid #ff0000; } QPushButton#CancelBtn:hover { background-color: #5a0000; }""")
        layout = QVBoxLayout(self); layout.setContentsMargins(20, 20, 20, 20); layout.setSpacing(15); lbl = QLabel("مركز الفحص والحجر"); lbl.setAlignment(Qt.AlignmentFlag.AlignCenter); layout.addWidget(lbl)
        self.btn_all = QPushButton("فحص شامل للنظام"); self.btn_all.setIcon(QIcon("icons/all-scan.png")) if os.path.exists("icons/all-scan.png") else None; self.btn_all.setIconSize(QSize(32, 32)); self.btn_all.clicked.connect(lambda: self.done(1)); layout.addWidget(self.btn_all)
        self.btn_folder = QPushButton("فحص مجلد محدد"); self.btn_folder.setIcon(QIcon("icons/scan-folder.png")) if os.path.exists("icons/scan-folder.png") else None; self.btn_folder.setIconSize(QSize(32, 32)); self.btn_folder.clicked.connect(lambda: self.done(2)); layout.addWidget(self.btn_folder)
        self.btn_quarantine = QPushButton("عرض الملفات المحجوزة"); self.btn_quarantine.setIcon(QIcon("icons/malware.png")) if os.path.exists("icons/malware.png") else (self.btn_quarantine.setIcon(QIcon("icons/block.png")) if os.path.exists("icons/block.png") else None); self.btn_quarantine.setIconSize(QSize(32, 32)); self.btn_quarantine.clicked.connect(lambda: self.done(3)); layout.addWidget(self.btn_quarantine)
        layout.addStretch(); self.btn_cancel = QPushButton("إلغاء"); self.btn_cancel.setObjectName("CancelBtn"); self.btn_cancel.setIcon(QIcon("icons/delete.png")) if os.path.exists("icons/delete.png") else None; self.btn_cancel.setIconSize(QSize(24, 24)); self.btn_cancel.clicked.connect(self.reject); layout.addWidget(self.btn_cancel)
    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'): delta = e.globalPosition().toPoint() - self.oldPos; self.move(self.x() + delta.x(), self.y() + delta.y()); self.oldPos = e.globalPosition().toPoint()

class QuarantineManager(QDialog):
    def __init__(self, engine, parent=None):
        super().__init__(parent); self.setWindowTitle("مدير الحجر الصحي"); self.setFixedSize(500, 450); self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog); self.engine = engine
        self.setStyleSheet("""QDialog { background-color: #0f1219; border: 2px solid #D4AF37; border-radius: 15px; } QListWidget { background-color: rgba(20, 20, 20, 0.8); color: white; border: 1px solid #555; border-radius: 10px; font-size: 14px; font-family: 'Noto Kufi Arabic'; outline: none; } QListWidget::item { padding: 15px; border-bottom: 1px solid #333; margin: 5px; border-radius: 5px; } QListWidget::item:selected { background-color: rgba(212, 175, 55, 0.2); border: 1px solid #D4AF37; color: #D4AF37; } QListWidget::item:hover { background-color: rgba(255, 255, 255, 0.05); } QLabel { color: #D4AF37; font-weight: bold; font-family: 'Noto Kufi Arabic'; } QPushButton { background-color: #333; color: white; border: 1px solid #555; padding: 10px; border-radius: 8px; font-weight: bold; font-family: 'Noto Kufi Arabic'; } QPushButton:hover { background-color: #555; border-color: #D4AF37; } QPushButton#Restore { background-color: #005500; } QPushButton#Delete { background-color: #550000; } QPushButton#Close { background-color: #444; }""")
        layout = QVBoxLayout(self); layout.setContentsMargins(25, 25, 25, 25); layout.setSpacing(15); title = QLabel("الملفات المحجوزة"); title.setAlignment(Qt.AlignmentFlag.AlignCenter); title.setStyleSheet("font-size: 26px; font-weight: bold; color: #D4AF37; margin-bottom: 10px;")
        glow = QGraphicsDropShadowEffect(); glow.setBlurRadius(20); glow.setColor(QColor("#D4AF37")); glow.setOffset(0, 0); title.setGraphicsEffect(glow); layout.addWidget(title)
        self.loading_lbl = QLabel("جاري تحميل الملفات... ⏳"); self.loading_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter); self.loading_lbl.setStyleSheet("color: #00FF00; font-weight: bold; font-size: 18px;"); layout.addWidget(self.loading_lbl)
        self.list_widget = QListWidget(); self.list_widget.setSpacing(5); layout.addWidget(self.list_widget)
        btn_layout = QHBoxLayout(); self.btn_restore = QPushButton("استرجاع"); self.btn_restore.setObjectName("Restore"); self.btn_restore.clicked.connect(self.restore_selected); self.btn_delete = QPushButton("حذف نهائي"); self.btn_delete.setObjectName("Delete"); self.btn_delete.clicked.connect(self.delete_selected); self.btn_close = QPushButton("إغلاق"); self.btn_close.setObjectName("Close"); self.btn_close.clicked.connect(self.accept); btn_layout.addWidget(self.btn_restore); btn_layout.addWidget(self.btn_delete); btn_layout.addWidget(self.btn_close); layout.addLayout(btn_layout)
        self.load_files_async()

    def load_files_async(self):
        from core_logic import FileLoaderThread
        self.list_widget.clear(); self.loading_lbl.show(); self.list_widget.hide(); self.btn_restore.setEnabled(False); self.btn_delete.setEnabled(False)
        self.loader_thread = FileLoaderThread(); self.loader_thread.file_signal.connect(self.add_file_to_list); self.loader_thread.finished_signal.connect(self.on_load_finished); self.loader_thread.start()

    def add_file_to_list(self, filename):
        item = QListWidgetItem(filename); item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        if os.path.exists("icons/malware.png"): item.setIcon(QIcon("icons/malware.png"))
        elif os.path.exists("icons/block.png"): item.setIcon(QIcon("icons/block.png"))
        self.list_widget.addItem(item)

    def on_load_finished(self):
        self.loading_lbl.hide(); self.list_widget.show()
        if self.list_widget.count() == 0:
            item = QListWidgetItem("لا توجد ملفات في الحجر الصحي."); item.setTextAlignment(Qt.AlignmentFlag.AlignCenter); self.list_widget.addItem(item)
            self.btn_restore.setEnabled(False); self.btn_delete.setEnabled(False)
        else: self.btn_restore.setEnabled(True); self.btn_delete.setEnabled(True)

    def restore_selected(self):
        item = self.list_widget.currentItem();
        if not item or "لا توجد" in item.text(): return
        name = item.text(); success, msg = self.engine.restore_file(name); QMessageBox.information(self, "استرجاع", msg); self.load_files_async()

    def delete_selected(self):
        item = self.list_widget.currentItem()
        if not item or "لا توجد" in item.text(): return
        reply = QMessageBox.question(self, "تأكيد", "هل أنت متأكد من حذف هذا الملف نهائياً؟", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes: name = item.text(); success, msg = self.engine.delete_quarantined_file(name); self.load_files_async()

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'): delta = e.globalPosition().toPoint() - self.oldPos; self.move(self.x() + delta.x(), self.y() + delta.y()); self.oldPos = e.globalPosition().toPoint()

class ConnectionAlertWindow(QDialog):
    def __init__(self, conn_info, parent=None):
        super().__init__(parent); self.setWindowTitle("⚠️ تنبيه اتصال مشبوه"); self.setFixedSize(450, 250); self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog | Qt.WindowType.WindowStaysOnTopHint)
        self.setStyleSheet("""QDialog { background-color: #1a0505; border: 3px solid #D4AF37; border-radius: 15px; } QLabel { color: white; font-size: 14px; font-family: 'Noto Kufi Arabic'; } QLabel#Header { color: #ff0000; font-size: 20px; font-weight: bold; } QPushButton { border-radius: 8px; padding: 10px; font-weight: bold; font-size: 14px; color: white; font-family: 'Noto Kufi Arabic'; } QPushButton#Allow { background-color: #008000; } QPushButton#Deny { background-color: #ff0000; }""")
        layout = QVBoxLayout(self); layout.setContentsMargins(30, 20, 30, 20); head = QLabel("تم اكتشاف اتصال شبكي مشبوه!"); head.setObjectName("Header"); layout.addWidget(head)
        info_text = f"المنفذ المشبوه (Port): {conn_info['port']} ({SUSPICIOUS_PORTS.get(conn_info['port'], 'غير معروف')})\n"
        info_text += f"العنوان البعيد (Remote): {conn_info['remote_ip']}:{conn_info['remote_port']}\n"; info_text += f"العملية (PID): {conn_info['pid']} ({conn_info['process_name']})"
        info = QLabel(info_text); info.setAlignment(Qt.AlignmentFlag.AlignCenter); layout.addWidget(info); layout.addSpacing(20)
        btn_layout = QHBoxLayout(); btn_allow = QPushButton("سماح بالاتصال"); btn_allow.setObjectName("Allow"); btn_deny = QPushButton("رفض (حظر)"); btn_deny.setObjectName("Deny")
        btn_allow.clicked.connect(lambda: self.done(1)); btn_deny.clicked.connect(lambda: self.done(0))
        btn_layout.addWidget(btn_deny); btn_layout.addWidget(btn_allow); layout.addLayout(btn_layout)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton: self.oldPos = e.globalPosition().toPoint()
    def mouseMoveEvent(self, e):
        if hasattr(self, 'oldPos'): delta = e.globalPosition().toPoint() - self.oldPos; self.move(self.x() + delta.x(), self.y() + delta.y()); self.oldPos = e.globalPosition().toPoint()

class ToastNotification(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent); self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.ToolTip | Qt.WindowType.WindowStaysOnTopHint); self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground); self.setFixedSize(350, 80)
        self.container = QFrame(self); self.container.setGeometry(0, 0, 350, 80); self.container.setStyleSheet("QFrame { background-color: rgba(5, 15, 5, 0.95); border: 1px solid #00FF00; border-left: 5px solid #D4AF37; border-radius: 5px; } QLabel { color: white; border: none; }")
        layout = QHBoxLayout(self.container); self.icon_lbl = QLabel(); self.icon_lbl.setFixedSize(40, 40); self.icon_lbl.setScaledContents(True); layout.addWidget(self.icon_lbl)
        text_layout = QVBoxLayout(); self.title_lbl = QLabel(); self.title_lbl.setStyleSheet("font-weight: bold; color: #D4AF37; font-size: 14px;"); self.body_lbl = QLabel(); self.body_lbl.setStyleSheet("font-size: 12px;"); text_layout.addWidget(self.title_lbl); text_layout.addWidget(self.body_lbl); layout.addLayout(text_layout)
        self.close_timer = QTimer(self); self.close_timer.timeout.connect(self.close)

    def show_message(self, title, body, icon_path):
        self.title_lbl.setText(title); self.body_lbl.setText(body)
        if os.path.exists(icon_path): self.icon_lbl.setPixmap(QPixmap(icon_path))
        geo = QApplication.primaryScreen().availableGeometry(); tx, ty = geo.width() - 370, geo.height() - 100; self.move(tx, geo.height()); self.show()
        self.anim = QPropertyAnimation(self, b"pos"); self.anim.setDuration(500); self.anim.setStartValue(QPoint(tx, geo.height())); self.anim.setEndValue(QPoint(tx, ty)); self.anim.setEasingCurve(QEasingCurve.Type.OutBack); self.anim.start()
        self.close_timer.start(5000)
