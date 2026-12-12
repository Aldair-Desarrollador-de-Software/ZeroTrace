<div align="center">

# 🛡️ ZeroTrace

**¿Tu PC está hackeada? Escáner de amenazas activas para Windows.**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Plataforma](https://img.shields.io/badge/plataforma-Windows-0078D6)
![Versión](https://img.shields.io/badge/versión-5.0-success)
![Licencia](https://img.shields.io/badge/licencia-MIT-green)

</div>

---

## 📖 Descripción

**ZeroTrace** es un script de Python que analiza tu equipo en busca de **señales de compromiso activo**: procesos sospechosos, conexiones de red anómalas, archivos recientes en carpetas de riesgo y servicios maliciosos. Al finalizar, da un **veredicto claro**: si tu PC está limpia o si hay indicios de que está siendo controlada por un atacante, y guarda un reporte detallado en un archivo de texto.

> ⚠️ Optimizado para **Windows**. En otros sistemas operativos algunas funciones (como el escaneo de servicios) no estarán disponibles.

## ✨ Características

- 🔍 **Escaneo de procesos**: revisa nombre, línea de comandos y módulos cargados en memoria de cada proceso en ejecución.
- 🧠 **Detección por palabras clave**: identifica herramientas y técnicas típicas de post-explotación (shells inversas, Meterpreter, Cobalt Strike, `psexec`, `wmiexec`, ejecución oculta de PowerShell, etc.).
- 🌐 **Análisis de conexiones de red**: detecta conexiones establecidas hacia puertos comúnmente usados por malware de C2 (Comando y Control) o hacia IPs externas inusuales, con resolución DNS inversa.
- 📁 **Revisión de archivos recientes**: busca ejecutables, scripts y DLLs creados o modificados en las últimas 72 horas en carpetas típicamente usadas por malware (`Temp`, `Downloads`, `AppData`, `ProgramData`, tareas programadas).
- ⚙️ **Escaneo de servicios de Windows**: busca servicios del sistema con nombres sospechosos (requiere permisos de administrador).
- 🧹 **Lista blanca de procesos legítimos**: evita falsos positivos en software común (navegadores, editores, clientes de mensajería, procesos del propio sistema).
- 🛑 **Cierre asistido de procesos**: si se detectan amenazas, permite finalizar los procesos sospechosos con confirmación explícita del usuario.
- 📝 **Reporte en texto**: guarda automáticamente un registro con marca de tiempo (`ZeroTrace_report.txt`) de todo lo detectado y del veredicto final.

## 🛠️ Tecnologías

| Categoría | Herramienta |
|---|---|
| Lenguaje | Python 3.8+ |
| Información de procesos y red | [`psutil`](https://pypi.org/project/psutil/) |
| Librerías estándar | `socket`, `os`, `subprocess`, `logging`, `datetime`, `platform` |

## 📋 Requisitos previos

- Windows 10/11 (recomendado; funcionalidad reducida en otros sistemas)
- Python 3.8 o superior
- Permisos de **administrador** (necesarios para el escaneo de servicios y para poder cerrar procesos correctamente)

## 🚀 Instalación

```bash
# 1. Clonar el repositorio
git clone https://github.com/Aldair-Desarrollador-de-Software/ZeroTrace.git
cd ZeroTrace

# 2. Instalar la dependencia
pip install psutil
```

## ▶️ Uso

Ejecuta el script **desde una terminal con privilegios de administrador** para obtener resultados completos:

```bash
python ZeroTrace.py
```

El programa:

1. Escanea procesos, memoria, red, archivos y servicios.
2. Muestra en pantalla un veredicto final: **PC limpia** o **PC comprometida**.
3. Si detecta procesos sospechosos, pregunta si deseas cerrarlos.
4. Guarda un reporte completo en `ZeroTrace_report.txt`, en la misma carpeta del script.

**Ejemplo de salida (equipo limpio):**

```text
ZeroTrace v5.0 – Escaneo profundo en curso...
Escaneando memoria, procesos, red, archivos, servicios y módulos...

═════════════════════════════════════════════════════════════
            TU PC ESTÁ LIMPIA – NO HAY RASTRO DE HACKEO ACTIVO
═════════════════════════════════════════════════════════════

Reporte completo guardado en: ZeroTrace_report.txt
```

## 🧩 Qué revisa internamente

| Módulo | Qué detecta |
|---|---|
| Procesos | Palabras clave maliciosas en línea de comandos, módulos (DLL) sospechosos cargados en memoria |
| Red | Conexiones establecidas a puertos típicos de C2 o a IPs externas fuera de rangos privados |
| Archivos | Ejecutables/scripts recientes (últimas 72h) en carpetas de riesgo, excluyendo rutas de herramientas legítimas conocidas |
| Servicios | Servicios de Windows con nombres que coinciden con patrones maliciosos (requiere admin) |

## ⚠️ Limitaciones y aviso

- Es una herramienta de **detección heurística basada en patrones**, no un antivirus ni un EDR profesional: puede generar **falsos negativos** (no detectar amenazas reales) y, en menor medida, **falsos positivos**.
- No sustituye a una solución de seguridad dedicada ni a una revisión forense profesional si sospechas de un compromiso serio.
- Cerrar procesos sospechosos puede provocar **pérdida de datos** no guardados; revisa cada proceso antes de confirmar el cierre.
- Pensado para uso **sobre tu propio equipo**, como primera línea de diagnóstico ante la sospecha de una intrusión.

## 🗺️ Roadmap

- [ ] Soporte ampliado para Linux/macOS
- [ ] Exportar reporte en formato JSON/HTML
- [ ] Interfaz gráfica (GUI)
- [ ] Base de firmas/patrones actualizable externamente
- [ ] Modo de solo lectura (sin opción de cerrar procesos)

## 🤝 Contribuir

1. Haz un *fork* del proyecto
2. Crea una rama: `git checkout -b feature/nueva-funcionalidad`
3. Realiza tus cambios y *commit*: `git commit -m "feat: agrega nueva funcionalidad"`
4. Sube la rama: `git push origin feature/nueva-funcionalidad`
5. Abre un *Pull Request*

## 📄 Licencia

Distribuido bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más información.

## 👨‍💻 Autor

**Aldair** – Desarrollador de Software

- GitHub: [@Aldair-Desarrollador-de-Software](https://github.com/Aldair-Desarrollador-de-Software)

---

<div align="center">⭐ Si este proyecto te fue útil, dale una estrella al repositorio ⭐</div>
