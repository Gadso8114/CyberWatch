# 🛡️ CyberWatch 2.0
### Vulnerability Intelligence System

## Descripción del proyecto

CyberWatch es una plataforma de inteligencia de ciberseguridad
orientada al análisis de vulnerabilidades mediante un proceso
ETL (Extract, Transform, Load).

El sistema integra información de CISA KEV y la API pública
de NVD para generar indicadores, gráficos interactivos,
reportes y clasificaciones de prioridad.

## Aplicación en línea

[Acceder a CyberWatch](https://cyberwatch-o6spq8e3avexqcyfxxeeun.streamlit.app/)

## Tecnologías utilizadas

- Python
- SQLite
- Pandas
- Streamlit
- Plotly
- Matplotlib
- Requests
- OpenPyXL

## Funcionalidades

- Dashboard interactivo de vulnerabilidades.
- Actualización automatizada de datos.
- Monitor ETL en tiempo real.
- Consulta individual de CVE.
- Clasificación por severidad y prioridad.
- Auditoría de calidad de datos.
- Historial de actualizaciones.
- Exportación de reportes Excel y CSV.
- Gráficos y conclusiones estadísticas.

## Arquitectura ETL

1. Descarga del catálogo CISA KEV.
2. Almacenamiento en SQLite.
3. Extracción de información mediante la API NVD.
4. Limpieza e integración de datos con Pandas.
5. Almacenamiento de resultados.
6. Análisis y visualización mediante Streamlit.

## Instalación y ejecución local

Instalar las dependencias:

    py -m pip install -r requirements.txt

Ejecutar la aplicación:

    py -m streamlit run app.py

Abrir en el navegador:

    http://localhost:8501

## Fuentes de información

- CISA Known Exploited Vulnerabilities:
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog

- National Vulnerability Database:
  https://nvd.nist.gov/

## Limitaciones

El sistema consulta las 100 vulnerabilidades más recientes
del catálogo KEV según su fecha de incorporación.

La clasificación de prioridad es orientativa y no sustituye
una evaluación profesional de riesgos.

El almacenamiento en Streamlit Cloud puede perder los cambios
realizados durante una sesión al reiniciar la aplicación.

## Información académica

- Universidad Latina de Costa Rica.
- Carrera: Ingeniería en Sistemas.
- Curso: BIS08 - Estructuras de Datos.
- Proyecto 2: De los Datos Crudos al Reporte Final.
- Año: 2026.

## Uso de inteligencia artificial

Se utilizó ChatGPT como herramienta de apoyo para el diseño,
generación y corrección de código, resolución de errores
y documentación del proyecto.

Se realizaron pruebas locales del funcionamiento del sistema
y del procesamiento ETL.
