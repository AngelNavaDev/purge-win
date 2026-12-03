# Purge — System & Storage Manager

**Purge** es una utilidad de escritorio nativa para Windows desarrollada por **Legacy Tech Solutions**, diseñada para ejecutar desinstalaciones masivas silenciosas, eliminar residuos ocultos del sistema y gestionar el almacenamiento visualmente con una interfaz oscura estilo *Liquid Glass*.

---

## Características Principales

### 1. Desinstalador en Lote Silencioso (Batch Uninstaller)
* **Escaneo Unificado:** Detecta aplicaciones instaladas desde el Registro de Windows (arquitecturas de 32 y 64 bits), paquetes modernos UWP/Appx y entradas de `winget`.
* **Ejecución en Cola:** Permite seleccionar múltiples programas y desinstalarlos en segundo plano sin interrupciones ni asistentes manuales, inyectando flags silenciosos (`/S`, `/quiet`, `/qn`) o mediante `winget uninstall --silent`.
* **Cazador de Residuos:** Tras cada desinstalación exitosa, rastrea carpetas huérfanas en `%LOCALAPPDATA%`, `%APPDATA%`, `%PROGRAMDATA%` y `Program Files` para enviarlas de forma segura a la Papelera de Reciclaje.

### 2. Gestión Inteligente de Almacenamiento
* **Limpieza de Temporales y Caché:** Analiza y libera espacio ocupado por archivos temporales del sistema (`%TEMP%`), miniaturas y caché de navegadores en un clic.
* **Radar de Archivos Pesados:** Escaneo multihilo (`ThreadPoolExecutor`) sobre directorios de usuario para localizar archivos que superen umbrales configurables (100 MB, 500 MB, 1 GB+).
* **Cazador de Duplicados:** Algoritmo de detección en dos fases (agrupación previa por tamaño exacto + verificación criptográfica `BLAKE2b`) que identifica archivos idénticos, conservando el original intacto y marcando únicamente las copias redundantes.

### 3. Seguridad y Auditoría (Fail-Safe)
* **Lista Blanca de Protección (`whitelist.json`):** Bloquea por defecto componentes críticos de Windows, runtimes (Visual C++, .NET, DirectX) y drivers para evitar daños al sistema operativo.
* **Puntos de Restauración:** Integración con WMI/PowerShell para generar puntos de restauración del sistema antes de ejecutar operaciones masivas.
* **Borrado No Destructivo:** Utiliza `send2trash` por defecto para enviar archivos y residuos a la Papelera de Reciclaje, con opción explícita de borrado permanente.
* **Registro Transaccional (`SQLite`):** Guarda un historial local (`database/purge_audit.db`) con marca de tiempo, módulo ejecutado, espacio recuperado y estado de cada operación.

---

## Stack Tecnológico

* **Core & Backend:** Python 3.11+ (`winreg`, `subprocess`, `ctypes`, `hashlib`, `psutil`, `sqlite3`)
* **Puente Desktop:** `pywebview` (renderizado nativo sobre Microsoft Edge WebView2)
* **Frontend:** HTML5 Semántico, Vanilla CSS3 (Custom Properties + Liquid Glass UI) y JavaScript ES6+ Modular (sin frameworks externos)

---

## Instalación y Uso en Desarrollo

1. **Clonar el repositorio:**
   ```bash
   git clone [https://github.com/AngelNavaDev/purge-win.git](https://github.com/AngelNavaDev/purge-win.git)
   cd purge-win

## Sugerencias, Reporte de Errores y Contacto

¿Tienes alguna idea para mejorar **Purge**, encontraste algún comportamiento inesperado o quieres solicitar una nueva función para la v1.1?

* **Correo directo:** [legacytechsolutions@pm.me](mailto:legacytechsolutions@pm.me)
* **Issues en GitHub:** Abre un ticket en la pestaña [Issues](https://github.com/AngelNavaDev/purge-win/issues) de este repositorio.
