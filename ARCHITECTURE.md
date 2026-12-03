# ARCHITECTURE.md — Purge (v1.0)

## 1. Visión General y Principios de Diseño
**Purge** es una utilidad de escritorio nativa para Windows desarrollada por Legacy Tech Solutions, orientada a la desinstalación masiva silenciosa, limpieza profunda de residuos y gestión visual de almacenamiento (inspirada en la fluidez de *Files de Google*).

* **Arquitectura Modular (Separation of Concerns):** La lógica del sistema operativo (`core/`) está estrictamente desacoplada de la capa de presentación (`ui/`). La comunicación se realiza mediante un puente RPC síncrono/asíncrono (`pywebview` JS-to-Python API).
* **Seguridad Primero (Fail-Safe):** Ninguna operación destructiva se ejecuta sin validar una lista blanca (`whitelist.json`), registrar auditoría en SQLite y ofrecer la creación de un Punto de Restauración de Windows.
* **Offline-First & Zero-Bloat:** Sin dependencias externas en la nube, sin frameworks CSS pesados (CSS3 nativo con variables y diseño *Liquid Glass / Dark Mode*) y ejecución ligera sobre WebView2.

---

## 2. Stack Tecnológico
* **Lenguaje Core:** Python 3.11+
* **Interfaz de Usuario:** HTML5, Vanilla CSS3 (Dark Mode + Liquid Glass), Vanilla JS (ES6+ Modules).
* **Puente Desktop:** `pywebview` (renderizado nativo vía Edge WebView2).
* **Persistencia Local:** `sqlite3` (historial de auditoría, caché de escaneos y configuración).
* **Módulos de Sistema:** `winreg`, `subprocess`, `ctypes`, `pathlib`, `hashlib` (BLAKE2b/SHA-256), `psutil`.

---

## 3. Estructura de Directorios

```text
purge-win/
├── ARCHITECTURE.md           # Documentación de arquitectura
├── main.py                   # Punto de entrada, verificación UAC y arranque de WebView2
├── requirements.txt          # Dependencias mínimas (pywebview, psutil, send2trash)
├── config/
│   └── whitelist.json        # Reglas de protección (componentes críticos, runtimes, drivers)
├── core/
│   ├── __init__.py
│   ├── api_bridge.py         # Clase expuesta a JavaScript (Controlador principal)
│   ├── app_scanner.py        # Lectura de winreg (32/64 bits), UWP/Appx y winget
│   ├── batch_uninstaller.py  # Cola de ejecución silenciosa y caza de residuos post-desinstalación
│   ├── storage_scanner.py    # Escáner de temporales, archivos pesados (>500MB) y duplicados por hash
│   ├── safety_manager.py     # Elevación UAC, Puntos de Restauración (WMI) y filtro Whitelist
│   └── audit_logger.py       # Registro transaccional en SQLite de cada acción realizada
├── database/
│   └── purge_audit.db        # Base de datos local generada automáticamente
└── ui/
    ├── index.html            # Estructura semántica SPA (Single Page Application)
    ├── css/
    │   ├── tokens.css        # Paleta de colores, tipografía, sombras y variables Liquid Glass
    │   └── layout.css        # Grid responsivo, tarjetas de almacenamiento y modales
    └── js/
        ├── app.js            # Estado global de la UI y enrutamiento de vistas
        ├── components.js     # Renderizado dinámico de tarjetas, listas y barras de progreso
        └── bridge_client.js  # Wrapper de llamadas hacia window.pywebview.api