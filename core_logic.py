import os
import random
import time
import json
import ssl
import socket
import urllib.request
import urllib.parse
from datetime import datetime
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from PyQt6.QtCore import QThread, pyqtSignal

try:
    from pray import Prayer, PrayerConf
    from protection_engine import FullSystemScanThread, ThreatDatabase, UpdateThread
except ImportError:
    class ThreatDatabase:
        def is_malware(self, path): return False, ""
        def delete_file(self, path): return True, "تم الحذف"
        def quarantine_file(self, path): return True, "تم الحجر"
        def restore_file(self, path): return True, "تم الاسترجاع"
        def delete_quarantined_file(self, path): return True, "تم حذف المحجور"
    class FullSystemScanThread(QThread): pass
    class UpdateThread(QThread): pass
    class Prayer: pass
    class PrayerConf: pass

try:
    import fast_monitor
    print("تم تحميل وحدة التسريع fast_monitor بنجاح (وضع الأداء العالي).")
except ImportError:
    print("تحذير: لم يتم العثور على fast_monitor.pyd، سيتم استخدام وضع بايثون اليدوي.")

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

        @staticmethod
        def get_running_processes_names():
            return [
                {'pid': p.pid, 'name': p.name()}
                for p in psutil.process_iter(['pid', 'name'])
            ]

        @staticmethod
        def get_suspicious_connections(suspicious_ports):
            alerts = []
            try:
                for conn in psutil.net_connections(kind='inet'):
                    if conn.status == 'ESTABLISHED' and conn.raddr and conn.laddr:
                        lport = conn.laddr.port
                        if lport in suspicious_ports:
                            alert = {
                                'pid': conn.pid,
                                'port': lport,
                                'local_port': lport,
                                'remote_ip': conn.raddr.ip,
                                'remote_port': conn.raddr.port,
                            }
                            alerts.append(alert)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
            return alerts

    fast_monitor = FastCalcFallback()

SUSPICIOUS_PORTS = {
    4444: "Metasploit",
    6667: "IRC/Trojans",
    8080: "Proxy/C2",
    31337: "Back Orifice",
    4711: "Android Debug Bridge (ADB)"
}

class ProtectionThread(QThread):
    alert_signal = pyqtSignal(str)
    threat_action_signal = pyqtSignal(str, str)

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
                current_processes = fast_monitor.get_running_processes_names()
                current_pids = set()
                for proc_info in current_processes:
                    pid = proc_info['pid']
                    name = proc_info['name'].lower()
                    current_pids.add(pid)
                    if pid == my_pid: continue
                    if name in self.SYSTEM_WHITELIST: continue
                    if pid in self.safe_processes_cache:
                        continue
                    try:
                        proc = psutil.Process(pid)
                        create_time = proc.create_time()
                        exe_path = proc.exe()
                        if not exe_path: continue
                        if "windows" in exe_path.lower():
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
                                self.safe_processes_cache[pid] = create_time
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        continue
                expired_pids = [p for p in self.safe_processes_cache if p not in current_pids]
                for p in expired_pids:
                    del self.safe_processes_cache[p]
            except Exception:
                pass
            time.sleep(5)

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
                alerts = fast_monitor.get_suspicious_connections(SUSPICIOUS_PORTS)
                for alert in alerts:
                    conn_key = (alert['local_port'], alert['remote_ip'], alert['remote_port'])
                    if conn_key not in self.checked_connections:
                        self.checked_connections.add(conn_key)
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
                time.sleep(10)
            except Exception as e:
                time.sleep(10)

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
            conf = PrayerConf(longitude=self.lng, latitude=self.lat, timezone=self.timezone, angle_ref=self.angle_ref, asr_madhab=self.asr_madhab)
            now = datetime.now()
            pt = Prayer(conf, now.date())
            def time_to_str(t_obj):
                return t_obj.strftime("%H:%M") if t_obj else "---"
            times = {
                'Fajr': time_to_str(pt.fajr_time()), 'Sunrise': time_to_str(pt.sherook_time()),
                'Dhuhr': time_to_str(pt.dohr_time()), 'Asr': time_to_str(pt.asr_time()),
                'Sunset': time_to_str(pt.maghreb_time()), 'Maghrib': time_to_str(pt.maghreb_time()),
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
                for f in files: self.file_signal.emit(f)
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
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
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

class AnimationThread(QThread):
    frame_ready = pyqtSignal(dict)

    def __init__(self, width, height, parent=None):
        super().__init__(parent)
        self.width = width
        self.height = height
        self._running = True
        self.nodes = []
        for _ in range(45):
            self.nodes.append({
                "x": random.randint(0, self.width), "y": random.randint(0, self.height),
                "dx": random.choice([-1, 1, -0.5, 0.5]), "dy": random.choice([-1, 1, -0.5, 0.5]),
                "size": random.randint(2, 4)
            })

    def run(self):
        while self._running:
            for node in self.nodes:
                node["x"] += node["dx"]
                node["y"] += node["dy"]
                if node["x"] < 0 or node["x"] > self.width: node["dx"] *= -1
                if node["y"] < 0 or node["y"] > self.height: node["dy"] *= -1

            connections = fast_monitor.calculate_connections(self.nodes)

            frame_data = {
                'nodes': self.nodes,
                'connections': connections
            }
            self.frame_ready.emit(frame_data)
            time.sleep(0.04)

    def stop(self):
        self._running = False
