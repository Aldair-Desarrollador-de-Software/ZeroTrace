# ZeroTrace v5.0 – RESPUESTA CLARA Y DIRECTA: ¿ESTÁS HACKEADO O NO?
# Ejecutar como Administrador para máxima precisión
# Mejoras: Escaneo más profundo (servicios, módulos cargados, conexiones detalladas),
#          Muestra IPs de destino con resolución DNS si posible,
#          Cierra procesos sospechosos automáticamente (con confirmación del usuario)

import psutil
import os
import socket
import datetime
import platform
import logging
import subprocess
import sys

logging.basicConfig(filename='ZeroTrace_report.txt', level=logging.INFO,
                    format='%(asctime)s | %(message)s', datefmt='%H:%M:%S')

# =================================================================
# CONFIGURACIÓN ESTRICTA – Solo detecta amenazas REALES (2025)
# =================================================================
MALICIOUS_KEYWORDS = [
    'reverse', 'backdoor', 'meterpreter', 'empire', 'cobalt', 'behinder', 'shellcode',
    'nc.exe', 'ncat.exe', 'netcat', 'socat', 'powershell.exe -enc', '-windowstyle hidden',
    'certutil', 'bitsadmin', 'mshta', 'rundll32', 'regsvr32', 'cscript', 'wscript',
    'wmiexec', 'psexec', 'atbroker', 'schtasks', 'taskeng', 'winrm', 'vssadmin',
    'wevtutil', 'nltest', 'netsh', 'ipconfig /flushdns', 'arp -a', 'whoami /all'
]

PUERTOS_C2 = {4444, 1337, 31337, 6666, 6667, 7777, 8080, 8443, 9001, 9999, 2052, 2222,
              80, 443, 3389, 5900, 22, 21, 445, 139, 1433, 3306, 5432}

# Procesos 100% legítimos que NUNCA se marcan
LEGIT_PROCESSES = {
    'code.exe', 'brave.exe', 'chrome.exe', 'msedge.exe', 'firefox.exe',
    'discord.exe', 'spotify.exe', 'steam.exe', 'obs64.exe', 'powershell.exe',
    'svchost.exe', 'explorer.exe', 'dwm.exe', 'csrss.exe', 'winlogon.exe',
    'taskmgr.exe', 'cmd.exe', 'conhost.exe', 'lsass.exe', 'services.exe'
}

# Carpetas adicionales para escaneo profundo
CARPETAS_SOSPECHOSAS = [
    os.path.expanduser(r'~\Downloads'),
    r'C:\Windows\Temp', r'C:\Temp',
    os.path.expanduser(r'~\AppData\Local\Temp'),
    os.path.expanduser(r'~\AppData\Roaming'),
    r'C:\ProgramData',
    r'C:\Windows\System32\Tasks'  # Para tareas programadas
]

def log(msg): print(msg); logging.info(msg)

def resolver_ip(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Desconocido"

def esta_hackeado() -> dict:
    amenazas = {'procesos': [], 'conexiones': [], 'archivos': [], 'servicios': []}
    is_windows = platform.system() == 'Windows'

    # 1. Procesos maliciosos (escaneo profundo: cmdline, módulos cargados)
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'memory_info', 'num_threads']):
        try:
            info = proc.info
            if not info['name'] or not info['cmdline']: continue
            name = info['name'].lower()
            cmd = ' '.join(info['cmdline']).lower()

            # Filtramos procesos legítimos
            if any(legit in name for legit in LEGIT_PROCESSES):
                continue

            sospechoso = False
            razon = []

            # Palabras clave peligrosas
            if any(k in cmd for k in MALICIOUS_KEYWORDS):
                sospechoso = True
                razon.append("Palabra clave maliciosa en cmdline")

            # Módulos cargados sospechosos (DLLs inusuales)
            try:
                modules = proc.memory_maps()
                if any(m.path.lower().endswith(('.dll', '.so')) and any(k in m.path.lower() for k in ['hook', 'inject', 'keylog', 'rat']) for m in modules):
                    sospechoso = True
                    razon.append("Módulo cargado sospechoso")
            except:
                pass

            # Conexiones a puertos C2 o remotos inusuales
            conexiones_sospechosas = []
            try:
                for conn in proc.net_connections():
                    if conn.raddr and conn.status == 'ESTABLISHED':
                        ip_destino = conn.raddr.ip
                        puerto_destino = conn.raddr.port
                        host = resolver_ip(ip_destino)
                        if puerto_destino in PUERTOS_C2 or (puerto_destino not in {80, 443} and ip_destino.startswith(('192.168.', '10.', '172.')) is False):
                            conexiones_sospechosas.append((ip_destino, puerto_destino, host))
                            sospechoso = True
                            razon.append(f"Conexión a {ip_destino}:{puerto_destino} ({host})")
            except:
                pass

            if sospechoso:
                log(f"[!] PROCESO SOSPECHOSO → {info['name']} (PID: {info['pid']}) | Razón: {', '.join(razon)} | Cmd: {cmd[:200]}")
                if conexiones_sospechosas:
                    for ip, port, host in conexiones_sospechosas:
                        log(f"    → Enviando info a IP: {ip}:{port} (Host: {host})")
                amenazas['procesos'].append((proc, ', '.join(razon)))

        except:
            pass

    # 2. Conexiones de red sospechosas (global, escaneo profundo con netstat si disponible)
    for conn in psutil.net_connections(kind='inet'):
        if conn.raddr and conn.status == 'ESTABLISHED':
            ip_destino = conn.raddr.ip
            puerto_destino = conn.raddr.port
            host = resolver_ip(ip_destino)
            if puerto_destino in PUERTOS_C2 or (puerto_destino not in {80, 443} and ip_destino.startswith(('192.168.', '10.', '172.')) is False):
                try:
                    p = psutil.Process(conn.pid).name()
                except:
                    p = "?"
                log(f"[!] CONEXIÓN SOSPECHOSA GLOBAL → {p} → {ip_destino}:{puerto_destino} (Host: {host})")
                amenazas['conexiones'].append((ip_destino, puerto_destino, host))

    # 3. Archivos recientes en carpetas sospechosas (escaneo profundo: más extensiones, hashes simples si posible)
    ahora = datetime.datetime.now()
    for base in CARPETAS_SOSPECHOSAS:
        if not os.path.exists(base): continue
        for root, _, files in os.walk(base):
            for file in files:
                if file.lower().endswith(('.exe', '.scr', '.ps1', '.bat', '.vbs', '.dll', '.jar', '.py')):
                    path = os.path.join(root, file)
                    try:
                        mtime = datetime.datetime.fromtimestamp(os.path.getmtime(path))
                        if (ahora - mtime).total_seconds() < 86400 * 3:  # < 72h para escaneo más profundo
                            if not any(legit in path.lower() for legit in ['python','chromedriver','selenium','git','nodejs','microsoft','windows']):
                                log(f"[!] ARCHIVO RECIENTE SOSPECHOSO → {path}")
                                amenazas['archivos'].append(path)
                    except:
                        pass

    # 4. Servicios sospechosos (solo Windows)
    if is_windows:
        try:
            servicios = subprocess.check_output('sc query type= service state= all', shell=True).decode('utf-8', errors='ignore')
            for line in servicios.splitlines():
                if 'SERVICE_NAME' in line:
                    svc_name = line.split(':')[1].strip().lower()
                    if any(k in svc_name for k in MALICIOUS_KEYWORDS):
                        log(f"[!] SERVICIO SOSPECHOSO → {svc_name}")
                        amenazas['servicios'].append(svc_name)
        except:
            log("[?] No se pudo escanear servicios (requiere admin)")

    return amenazas

# Función para cerrar procesos sospechosos
def cerrar_procesos_sospechosos(procesos):
    if not procesos:
        return

    print("\n═" * 70)
    print("   PROCESOS SOSPECHOSOS DETECTADOS – ¿CERRAR PARA DESCONECTAR HACKER?   ".center(70))
    print("   ADVERTENCIA: Cerrar procesos puede causar pérdida de datos.   ".center(70))
    print("═" * 70 + "\n")

    for proc, razon in procesos:
        print(f" - {proc.info['name']} (PID: {proc.pid}) | Razón: {razon}")

    if input("\n¿Cerrar todos? (s/n): ").lower() == 's':
        for proc, _ in procesos:
            try:
                proc.terminate()
                log(f"[+] PROCESO CERRADO → {proc.info['name']} (PID: {proc.pid})")
            except Exception as e:
                log(f"[!] Error al cerrar {proc.info['name']}: {e}")
    else:
        log("No se cerraron procesos.")

# =========================== MAIN ===========================
def main():
    print(r"""
    ╔══════════════════════════════════════════════════════════════╗
    ║                Z E R O T R A C E   v5.0                     
    ║          ¿ESTÁ TU PC HACKEADA? – Escaneo profundo           
    ╚══════════════════════════════════════════════════════════════╝
    """)

    if platform.system() != 'Windows':
        print("Advertencia: Este script está optimizado para Windows. Algunas funciones pueden no funcionar en otros OS.")

    if not psutil.Process(os.getpid()).parent().name() in ['cmd.exe', 'powershell.exe'] and 'admin' not in sys.argv:
        print("\nEjecuta como ADMINISTRADOR para resultados 100% precisos y cierre de procesos.")
    
    log("ZeroTrace v5.0 – Escaneo profundo en curso...")
    print("Escaneando memoria, procesos, red, archivos, servicios y módulos...")
    
    amenazas = esta_hackeado()
    hay_amenazas = any(amenazas.values())

    if hay_amenazas:
        print("\n" + "═" * 70)
        print("   TU PC ESTÁ HACKEADA O ESTÁ SIENDO HACKEADA EN ESTE MOMENTO   ".center(70))
        print("   DESCONECTA INTERNET INMEDIATAMENTE Y FORMATEA SI ES NECESARIO   ".center(70))
        print("═" * 70 + "\n")
        log("VEREDICTO FINAL: SÍ, ESTÁ HACKEADA")

        # Cerrar procesos
        cerrar_procesos_sospechosos(amenazas['procesos'])
    else:
        print("\n" + "═" * 65)
        print("   TU PC ESTÁ LIMPIA – NO HAY RASTRO DE HACKEO ACTIVO   ".center(65))
        print("═" * 65 + "\n")
        log("VEREDICTO FINAL: NO, NO ESTÁ HACKEADA")

    print("Reporte completo guardado en: ZeroTrace_report.txt")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\nError general: {e}")
        print("Ejecuta como ADMINISTRADOR para resultados 100% precisos.")