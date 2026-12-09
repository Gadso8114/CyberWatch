
import streamlit as st
import pandas as pd
import plotly.express as px
import sqlite3
import subprocess
import sys
import time
import queue
import threading
import os

from pathlib import Path
from calidad import mostrar_calidad
from historial import mostrar_historial, registrar_actualizacion
from consulta_cve import mostrar_consulta

# ==========================================
# CONFIGURACION
# ==========================================

BASE = Path(__file__).resolve().parent
RESULTADOS = BASE / "resultados"
DATA = BASE / "data"
BD = DATA / "cyberwatch.db"

st.set_page_config(
    page_title="CyberWatch 2.0",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# DISEÑO PROFESIONAL
# ==========================================

st.markdown("""
<style>

.stApp {
    background-color: #080f1c;
    color: #f1f5f9;
}

[data-testid="stSidebar"] {
    background-color: #101b2d;
    border-right: 1px solid #253449;
}

[data-testid="stMetric"] {
    background-color: #111d2f;
    border: 1px solid #253449;
    padding: 20px;
    border-radius: 14px;
}

[data-testid="stMetricValue"] {
    color: #38bdf8;
}

h1, h2, h3 {
    color: #e2e8f0;
}

.stButton > button,
.stDownloadButton > button {
    background-color: #0e7490;
    color: white;
    border: none;
    border-radius: 8px;
    padding: 10px 20px;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    background-color: #0891b2;
    color: white;
}

.cw-header {
    background: linear-gradient(
        120deg, #111d2f, #102c42
    );
    border: 1px solid #253449;
    border-radius: 16px;
    padding: 30px;
    margin-bottom: 25px;
}

.cw-title {
    color: #38bdf8;
    font-size: 36px;
    font-weight: 800;
    letter-spacing: 3px;
}

.cw-subtitle {
    color: #94a3b8;
    font-size: 15px;
    margin-top: 8px;
}

</style>
""", unsafe_allow_html=True)

# ==========================================
# CARGAR DATOS
# ==========================================

@st.cache_data
def cargar_datos(modificacion):

    archivo = RESULTADOS / "cyberwatch_final.csv"

    if not archivo.exists():
        return pd.DataFrame()

    df = pd.read_csv(
        archivo,
        encoding="utf-8-sig"
    )

    df["cvss"] = pd.to_numeric(
        df["cvss"],
        errors="coerce"
    )

    return df


archivo_final = RESULTADOS / "cyberwatch_final.csv"

modificacion = (
    archivo_final.stat().st_mtime_ns
    if archivo_final.exists()
    else 0
)

df = cargar_datos(modificacion)

# ==========================================
# PALETA DE COLORES
# ==========================================

COLORES = {
    "CRITICA": "#EF4444",
    "ALTA": "#F97316",
    "MEDIA": "#EAB308",
    "BAJA": "#22C55E",
    "NINGUNA": "#94A3B8",
    "SIN CLASIFICAR": "#64748B",
    "CONOCIDO": "#EF4444",
    "DESCONOCIDO": "#64748B",
    "URGENTE": "#EF4444",
    "REVISAR": "#38BDF8",
    "REQUIERE EVALUACION": "#64748B"
}

# ==========================================
# FUNCIONES GENERALES
# ==========================================

def personalizar(fig):

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#111d2f",
        plot_bgcolor="#111d2f",
        font_color="#e2e8f0",
        margin=dict(
            l=25,
            r=25,
            t=65,
            b=25
        ),
        height=390
    )

    return fig


def resumen_columna(datos, columna, etiqueta):

    return (
        datos[columna]
        .value_counts()
        .rename_axis(etiqueta)
        .reset_index(name="Cantidad")
    )


def leer_salida(pipe, cola):

    try:

        for linea in pipe:
            cola.put(linea)

    finally:

        pipe.close()
        cola.put(None)


def guardar_historial_seguro(estado, detalle):

    try:

        registrar_actualizacion(
            estado=estado,
            detalle=detalle
        )

    except Exception as error:

        st.warning(
            f"No se pudo guardar el historial: {error}"
        )


# ==========================================
# MENU LATERAL
# ==========================================

with st.sidebar:

    st.title("🛡️ CyberWatch")

    st.caption(
        "Vulnerability Intelligence System"
    )

    st.divider()

    pagina = st.radio(
        "NAVEGACIÓN",
        [
            "Visión general",
            "Vulnerabilidades",
            "Inteligencia de amenazas",
            "Consulta CVE",
            "Reportes",
            "Pipeline ETL",
            "Calidad de datos",
            "Historial de actualizaciones",
            "Acerca del proyecto"
        ]
    )

    st.divider()

    st.subheader("Filtros globales")

    filtro_fabricante = []
    filtro_severidad = []
    filtro_ransomware = "TODOS"

    if not df.empty:

        fabricantes = sorted(
            df["fabricante"].dropna().unique()
        )

        filtro_fabricante = st.multiselect(
            "Fabricante",
            fabricantes
        )

        filtro_severidad = st.multiselect(
            "Severidad",
            sorted(
                df["severidad"].dropna().unique()
            )
        )

        filtro_ransomware = st.selectbox(
            "Ransomware",
            ["TODOS"] + sorted(
                df["ransomware"].dropna().unique()
            )
        )

        st.caption(
            "Los filtros se aplican a las pantallas "
            "de análisis y reportes."
        )

    else:

        st.info("Todavía no existen datos.")

    st.divider()

    st.caption("FUENTES DE INFORMACIÓN")

    st.write("🔵 CISA KEV")
    st.write("🔵 NIST NVD")
    st.write("🔵 SQLite")

    st.divider()

    st.caption("CyberWatch | Versión 2.0")

# ==========================================
# APLICAR FILTROS
# ==========================================

datos = df.copy()

if not datos.empty:

    if filtro_fabricante:

        datos = datos[
            datos["fabricante"].isin(
                filtro_fabricante
            )
        ]

    if filtro_severidad:

        datos = datos[
            datos["severidad"].isin(
                filtro_severidad
            )
        ]

    if filtro_ransomware != "TODOS":

        datos = datos[
            datos["ransomware"] == filtro_ransomware
        ]

# ==========================================
# ENCABEZADO HTML CORREGIDO
# ==========================================

st.markdown(
    '<div class="cw-header">'
    '<div class="cw-title">'
    '🛡️ CYBERWATCH 2.0'
    '</div>'
    '<div class="cw-subtitle">'
    'VULNERABILITY INTELLIGENCE SYSTEM | '
    'Plataforma de análisis de ciberseguridad'
    '</div>'
    '</div>',
    unsafe_allow_html=True
)

if not df.empty:

    if "fecha_actualizacion" in df.columns:

        st.caption(
            "Última actualización de resultados: "
            + str(df["fecha_actualizacion"].iloc[0])
        )

paginas_con_datos = [
    "Visión general",
    "Vulnerabilidades",
    "Inteligencia de amenazas",
    "Reportes"
]

if df.empty and pagina in paginas_con_datos:

    st.warning(
        "No existen resultados almacenados. "
        "Ingrese al Pipeline ETL para generar los datos."
    )

    st.stop()

# ==========================================
# VISION GENERAL
# ==========================================

if pagina == "Visión general":

    st.subheader("Centro de inteligencia")

    total = len(datos)

    criticas = int(
        (datos["severidad"] == "CRITICA").sum()
    )

    altas = int(
        (datos["severidad"] == "ALTA").sum()
    )

    ransomware = int(
        (datos["ransomware"] == "CONOCIDO").sum()
    )

    promedio = datos["cvss"].mean()

    porcentaje = (
        (criticas + altas) / total * 100
        if total else 0
    )

    c1, c2, c3, c4, c5 = st.columns(5)

    c1.metric("Vulnerabilidades", total)

    c2.metric("🔴 Críticas", criticas)

    c3.metric("🟠 Altas", altas)

    c4.metric("Ransomware conocido", ransomware)

    c5.metric(
        "CVSS promedio",
        f"{promedio:.2f}"
        if pd.notna(promedio)
        else "N/D"
    )

    st.info(
        f"El {porcentaje:.1f}% de las "
        "vulnerabilidades seleccionadas "
        "presenta severidad alta o crítica."
    )

    if datos.empty:

        st.warning(
            "No hay resultados para estos filtros."
        )

    else:

        izquierda, derecha = st.columns(2)

        with izquierda:

            resumen = resumen_columna(
                datos,
                "severidad",
                "Severidad"
            )

            fig = px.pie(
                resumen,
                names="Severidad",
                values="Cantidad",
                hole=0.65,
                color="Severidad",
                color_discrete_map=COLORES,
                title="Distribución de severidad"
            )

            st.plotly_chart(
                personalizar(fig),
                use_container_width=True
            )

        with derecha:

            resumen = resumen_columna(
                datos,
                "fabricante",
                "Fabricante"
            ).head(10)

            fig = px.bar(
                resumen,
                x="Cantidad",
                y="Fabricante",
                orientation="h",
                title="Fabricantes más frecuentes",
                color_discrete_sequence=[
                    "#38BDF8"
                ]
            )

            fig.update_yaxes(
                autorange="reversed"
            )

            st.plotly_chart(
                personalizar(fig),
                use_container_width=True
            )

        izquierda, derecha = st.columns(2)

        with izquierda:

            resumen = resumen_columna(
                datos,
                "ransomware",
                "Ransomware"
            )

            fig = px.bar(
                resumen,
                x="Ransomware",
                y="Cantidad",
                color="Ransomware",
                color_discrete_map=COLORES,
                title="Uso conocido de ransomware"
            )

            st.plotly_chart(
                personalizar(fig),
                use_container_width=True
            )

        with derecha:

            fig = px.histogram(
                datos.dropna(subset=["cvss"]),
                x="cvss",
                nbins=10,
                title="Distribución de puntuaciones CVSS",
                color_discrete_sequence=[
                    "#A78BFA"
                ],
                labels={
                    "cvss": "Puntuación CVSS"
                }
            )

            fig.update_yaxes(
                title="Frecuencia"
            )

            st.plotly_chart(
                personalizar(fig),
                use_container_width=True
            )

        st.subheader(
            "Vulnerabilidades prioritarias"
        )

        prioritarias = datos[
            datos["prioridad"].isin(
                ["URGENTE", "ALTA"]
            )
        ].copy()

        prioritarias["orden"] = (
            prioritarias["prioridad"]
            .map({"URGENTE": 1, "ALTA": 2})
        )

        prioritarias = prioritarias.sort_values(
            ["orden", "cvss"],
            ascending=[True, False]
        )

        st.dataframe(
            prioritarias[
                [
                    "cve_id",
                    "fabricante",
                    "producto",
                    "cvss",
                    "severidad",
                    "prioridad"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

# ==========================================
# EXPLORADOR DE VULNERABILIDADES
# ==========================================

elif pagina == "Vulnerabilidades":

    st.subheader(
        "Explorador de vulnerabilidades"
    )

    busqueda = st.text_input(
        "Buscar CVE, fabricante o producto",
        placeholder="Ejemplo: CVE-2026 o Microsoft"
    )

    encontrados = datos.copy()

    if busqueda:

        mascara = (
            encontrados["cve_id"].str.contains(
                busqueda,
                case=False,
                na=False,
                regex=False
            )
            |
            encontrados["fabricante"].str.contains(
                busqueda,
                case=False,
                na=False,
                regex=False
            )
            |
            encontrados["producto"].str.contains(
                busqueda,
                case=False,
                na=False,
                regex=False
            )
        )

        encontrados = encontrados[mascara]

    st.write(
        f"Resultados encontrados: {len(encontrados)}"
    )

    st.dataframe(
        encontrados[
            [
                "cve_id",
                "fabricante",
                "producto",
                "cvss",
                "severidad",
                "ransomware",
                "prioridad"
            ]
        ],
        use_container_width=True,
        hide_index=True,
        column_config={
            "cvss": st.column_config.ProgressColumn(
                "CVSS",
                min_value=0,
                max_value=10,
                format="%.1f"
            )
        }
    )

    if not encontrados.empty:

        st.divider()

        cve = st.selectbox(
            "Seleccionar vulnerabilidad",
            encontrados["cve_id"].tolist()
        )

        fila = encontrados[
            encontrados["cve_id"] == cve
        ].iloc[0]

        st.subheader(cve)

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "CVSS",
            fila["cvss"]
            if pd.notna(fila["cvss"])
            else "N/D"
        )

        c2.metric(
            "Severidad",
            fila["severidad"]
        )

        c3.metric(
            "Prioridad",
            fila["prioridad"]
        )

        st.write(
            "**Fabricante:**",
            fila["fabricante"]
        )

        st.write(
            "**Producto:**",
            fila["producto"]
        )

        st.write(
            "**Vulnerabilidad:**",
            fila["vulnerabilidad"]
        )

        st.write(
            "**Descripción:**",
            fila["descripcion"]
        )

        st.write(
            "**Acción recomendada por CISA:**",
            fila["accion_requerida"]
        )

        st.write(
            "**Fecha de publicación:**",
            fila["fecha_publicacion"]
        )

        st.write(
            "**Fecha de incorporación a KEV:**",
            fila["fecha_agregado"]
        )

        st.write(
            "**Fecha límite CISA:**",
            fila["fecha_limite"]
        )

        st.write(
            "**Ransomware:**",
            fila["ransomware"]
        )

        st.link_button(
            "Consultar ficha oficial NVD",
            f"https://nvd.nist.gov/vuln/detail/{cve}"
        )

    else:

        st.warning(
            "No se encontraron vulnerabilidades."
        )

# ==========================================
# INTELIGENCIA DE AMENAZAS
# ==========================================

elif pagina == "Inteligencia de amenazas":

    st.subheader("Análisis de amenazas")

    if datos.empty:

        st.warning(
            "No existen datos seleccionados."
        )

    else:

        dias = pd.to_numeric(
            datos["dias_hasta_kev"],
            errors="coerce"
        )

        validos = datos[
            dias.notna() & (dias >= 0)
        ].copy()

        validos["dias_hasta_kev"] = dias[
            validos.index
        ]

        if not validos.empty:

            c1, c2, c3 = st.columns(3)

            c1.metric(
                "Promedio de días",
                f"{validos['dias_hasta_kev'].mean():.1f}"
            )

            c2.metric(
                "Mediana de días",
                f"{validos['dias_hasta_kev'].median():.1f}"
            )

            c3.metric(
                "Máximo de días",
                int(
                    validos["dias_hasta_kev"].max()
                )
            )

            fig = px.histogram(
                validos,
                x="dias_hasta_kev",
                nbins=15,
                title="Tiempo hasta inclusión en KEV",
                labels={
                    "dias_hasta_kev": "Días"
                },
                color_discrete_sequence=[
                    "#A78BFA"
                ]
            )

            fig.update_yaxes(
                title="Frecuencia"
            )

            st.plotly_chart(
                personalizar(fig),
                use_container_width=True
            )

            fig = px.scatter(
                validos,
                x="dias_hasta_kev",
                y="cvss",
                color="severidad",
                hover_name="cve_id",
                color_discrete_map=COLORES,
                title="Tiempo hasta KEV frente a CVSS",
                labels={
                    "dias_hasta_kev": "Días hasta KEV",
                    "cvss": "Puntuación CVSS"
                }
            )

            st.plotly_chart(
                personalizar(fig),
                use_container_width=True
            )

        else:

            st.warning(
                "No existen fechas válidas "
                "para este análisis."
            )

        st.subheader(
            "Clasificación de prioridades"
        )

        resumen = resumen_columna(
            datos,
            "prioridad",
            "Prioridad"
        )

        fig = px.bar(
            resumen,
            x="Prioridad",
            y="Cantidad",
            color="Prioridad",
            title="Prioridades de atención",
            color_discrete_map=COLORES
        )

        st.plotly_chart(
            personalizar(fig),
            use_container_width=True
        )

        st.caption(
            "La inclusión en KEV no representa "
            "la fecha del primer ataque. "
            "Las prioridades son orientativas."
        )

# ==========================================
# CONSULTA CVE
# ==========================================

elif pagina == "Consulta CVE":

    mostrar_consulta()

# ==========================================
# REPORTES
# ==========================================

elif pagina == "Reportes":

    st.subheader("Centro de reportes")

    st.write(
        "Descargue los resultados del "
        "procesamiento de datos."
    )

    archivos = [
        (
            "CyberWatch_Reporte.xlsx",
            "📊 Descargar reporte Excel",
            "application/vnd.openxmlformats-"
            "officedocument.spreadsheetml.sheet"
        ),
        (
            "cyberwatch_final.csv",
            "📁 Descargar datos CSV",
            "text/csv"
        ),
        (
            "ranking_prioridades.csv",
            "📋 Descargar ranking de prioridades",
            "text/csv"
        ),
        (
            "conclusiones.txt",
            "📄 Descargar conclusiones",
            "text/plain"
        )
    ]

    for nombre, etiqueta, mime in archivos:

        archivo = RESULTADOS / nombre

        if archivo.exists():

            st.download_button(
                etiqueta,
                data=archivo.read_bytes(),
                file_name=nombre,
                mime=mime
            )

        else:

            st.caption(
                f"Archivo pendiente: {nombre}"
            )

    st.download_button(
        "Descargar datos filtrados",
        data=datos.to_csv(
            index=False
        ).encode("utf-8-sig"),
        file_name="cyberwatch_filtrado.csv",
        mime="text/csv"
    )

    archivo_errores = DATA / "errores_nvd.csv"

    if archivo_errores.exists():

        st.download_button(
            "Descargar registro de errores NVD",
            data=archivo_errores.read_bytes(),
            file_name="errores_nvd.csv",
            mime="text/csv"
        )

    st.divider()

    st.subheader("Galería de gráficos")

    graficos = sorted(
        (RESULTADOS / "graficos").glob("*.png")
    )

    columnas = st.columns(2)

    for i, archivo in enumerate(graficos):

        with columnas[i % 2]:

            st.image(
                str(archivo),
                use_container_width=True
            )

# ==========================================
# PIPELINE ETL EN TIEMPO REAL
# ==========================================

elif pagina == "Pipeline ETL":

    st.subheader(
        "Monitor del Pipeline ETL"
    )

    st.caption(
        "CYBERWATCH 2.0 | REAL-TIME ETL MONITOR"
    )

    st.warning(
        "La actualización consulta nuevamente "
        "las vulnerabilidades de NVD. "
        "Puede tardar varios minutos. "
        "Cierre el reporte Excel antes de continuar."
    )

    etapas = [
        (
            "actualizar_cisa.py",
            "Descarga del catálogo CISA"
        ),
        (
            "crear_bd.py",
            "Actualización de SQLite"
        ),
        (
            "extract_api.py",
            "Extracción API NVD"
        ),
        (
            "transform.py",
            "Transformación de datos"
        ),
        (
            "load.py",
            "Almacenamiento y Excel"
        ),
        (
            "analisis.py",
            "Análisis y gráficos"
        )
    ]

    actualizar = st.button(
        "🔄 Actualizar datos",
        type="primary"
    )

    st.subheader(
        "Estado del procesamiento"
    )

    estados = {}

    for archivo, nombre in etapas:

        estados[archivo] = st.empty()

        estados[archivo].info(
            f"⚪ Pendiente | {nombre}"
        )

    st.divider()

    st.subheader("Progreso general")

    progreso = st.progress(0)

    st.subheader("Monitor de consultas NVD")

    progreso_api = st.progress(0)

    c1, c2, c3, c4 = st.columns(4)

    indicador_total = c1.empty()
    indicador_ok = c2.empty()
    indicador_error = c3.empty()
    indicador_tiempo = c4.empty()

    indicador_total.metric(
        "Procesados",
        "0 / 100"
    )

    indicador_ok.metric(
        "Obtenidos",
        0
    )

    indicador_error.metric(
        "No obtenidos",
        0
    )

    indicador_tiempo.metric(
        "Tiempo",
        "00:00"
    )

    cve_actual = st.empty()

    st.subheader("Registro de actividad")

    consola = st.empty()

    consola.code(
        "Sistema preparado para iniciar.",
        language="text"
    )

    if actualizar:

        st.session_state["actualizado"] = False

        inicio = time.monotonic()

        correcto = True

        registros = []

        total_api = 100
        procesados = 0
        obtenidos = 0
        fallidos = 0

        exitos_api = set()
        errores_api = set()

        codigo_actual = None

        for i, (script, nombre) in enumerate(etapas):

            estados[script].warning(
                f"🔵 En ejecución | {nombre}"
            )

            proceso = None

            try:

                ruta = BASE / script

                if not ruta.exists():

                    raise FileNotFoundError(
                        f"No existe el archivo {script}"
                    )

                entorno = os.environ.copy()

                entorno["PYTHONIOENCODING"] = "utf-8"

                proceso = subprocess.Popen(
                    [
                        sys.executable,
                        "-u",
                        str(ruta)
                    ],
                    cwd=str(BASE),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    env=entorno
                )

                mensajes = queue.Queue()

                hilo = threading.Thread(
                    target=leer_salida,
                    args=(
                        proceso.stdout,
                        mensajes
                    ),
                    daemon=True
                )

                hilo.start()

                inicio_etapa = time.monotonic()

                while True:

                    transcurrido = int(
                        time.monotonic() - inicio
                    )

                    minutos, segundos = divmod(
                        transcurrido,
                        60
                    )

                    indicador_tiempo.metric(
                        "Tiempo",
                        f"{minutos:02d}:{segundos:02d}"
                    )

                    if (
                        time.monotonic() - inicio_etapa
                        > 3600
                    ):

                        raise TimeoutError(
                            f"{script} excedió "
                            "el tiempo permitido."
                        )

                    try:

                        linea = mensajes.get(
                            timeout=0.5
                        )

                    except queue.Empty:

                        continue

                    if linea is None:

                        break

                    linea = linea.strip()

                    if not linea:

                        continue

                    registros.append(
                        f"[{script}] {linea}"
                    )

                    if script == "extract_api.py":

                        if linea.startswith(
                            "Vulnerabilidades a consultar:"
                        ):

                            total_api = int(
                                linea.split(":")[-1].strip()
                            )

                        elif linea.startswith(
                            "Consultando:"
                        ):

                            codigo_actual = linea.split(
                                ":", 1
                            )[1].strip()

                            cve_actual.info(
                                f"Consultando: {codigo_actual}"
                            )

                        elif linea.startswith("CVSS:"):

                            if codigo_actual:

                                exitos_api.add(
                                    codigo_actual
                                )

                                errores_api.discard(
                                    codigo_actual
                                )

                        elif (
                            linea.startswith(
                                "Error consultando"
                            )
                            or linea.startswith(
                                "Sin informacion disponible"
                            )
                        ):

                            if (
                                codigo_actual
                                and codigo_actual not in exitos_api
                            ):

                                errores_api.add(
                                    codigo_actual
                                )

                        obtenidos = len(exitos_api)

                        fallidos = len(errores_api)

                        procesados = (
                            obtenidos + fallidos
                        )

                        indicador_total.metric(
                            "Procesados",
                            f"{procesados} / {total_api}"
                        )

                        indicador_ok.metric(
                            "Obtenidos",
                            obtenidos
                        )

                        indicador_error.metric(
                            "No obtenidos",
                            fallidos
                        )

                        progreso_api.progress(
                            min(
                                procesados / max(total_api, 1),
                                1.0
                            )
                        )

                    consola.code(
                        "\n".join(registros[-18:]),
                        language="text"
                    )

                codigo_salida = proceso.wait(
                    timeout=10
                )

                if codigo_salida != 0:

                    raise RuntimeError(
                        f"Error ejecutando {script}. "
                        f"Código: {codigo_salida}"
                    )

                if script == "extract_api.py":

                    archivo_api = (
                        DATA / "datos_nvd.csv"
                    )

                    datos_api = pd.read_csv(
                        archivo_api
                    )

                    obtenidos = int(
                        datos_api["cve_id"].nunique()
                    )

                    fallidos = max(
                        total_api - obtenidos,
                        0
                    )

                    procesados = total_api

                    indicador_total.metric(
                        "Procesados",
                        f"{procesados} / {total_api}"
                    )

                    indicador_ok.metric(
                        "Obtenidos",
                        obtenidos
                    )

                    indicador_error.metric(
                        "No obtenidos",
                        fallidos
                    )

                    progreso_api.progress(1.0)

                    if fallidos:

                        cve_actual.warning(
                            "Extracción finalizada con "
                            f"{fallidos} CVEs no obtenidos."
                        )

                    else:

                        cve_actual.success(
                            "Todos los CVEs fueron obtenidos."
                        )

                estados[script].success(
                    f"🟢 Completado | {nombre}"
                )

                progreso.progress(
                    (i + 1) / len(etapas)
                )

            except Exception as error:

                correcto = False

                estados[script].error(
                    f"🔴 Fallido | {nombre}"
                )

                st.error(
                    f"Error en {script}: {error}"
                )

                guardar_historial_seguro(
                    estado="FALLIDO",
                    detalle=f"{script}: {error}"
                )

                break

            finally:

                if (
                    proceso is not None
                    and proceso.poll() is None
                ):

                    proceso.kill()
                    proceso.wait()

        transcurrido = int(
            time.monotonic() - inicio
        )

        minutos, segundos = divmod(
            transcurrido,
            60
        )

        indicador_tiempo.metric(
            "Tiempo",
            f"{minutos:02d}:{segundos:02d}"
        )

        if correcto:

            guardar_historial_seguro(
                estado="EXITOSO",
                detalle=(
                    "Pipeline ETL completado. "
                    f"NVD: {obtenidos} obtenidos, "
                    f"{fallidos} no obtenidos."
                )
            )

            st.cache_data.clear()

            st.success(
                "Pipeline actualizado correctamente."
            )

            if fallidos:

                st.warning(
                    f"{fallidos} vulnerabilidades "
                    "no pudieron recuperarse. "
                    "Revise Calidad de datos."
                )

            st.session_state["actualizado"] = True

        else:

            st.error(
                "El procesamiento fue interrumpido. "
                "Revise el registro de actividad."
            )

        st.session_state["registro_etl"] = (
            "\n".join(registros)
        )

    if st.session_state.get("registro_etl"):

        st.download_button(
            "Descargar registro de actividad",
            data=st.session_state[
                "registro_etl"
            ].encode("utf-8"),
            file_name="registro_etl.txt",
            mime="text/plain"
        )

    if st.session_state.get("actualizado"):

        if st.button("Recargar dashboard"):

            st.session_state["actualizado"] = False

            st.rerun()

    st.divider()

    st.subheader(
        "Estado de almacenamiento"
    )

    if BD.exists():

        with sqlite3.connect(BD) as conn:

            tablas = pd.read_sql_query(
                """
                SELECT name AS Tabla
                FROM sqlite_master
                WHERE type = 'table'
                ORDER BY name
                """,
                conn
            )

        st.dataframe(
            tablas,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.warning(
            "La base de datos todavía no existe."
        )

# ==========================================
# CALIDAD DE DATOS
# ==========================================

elif pagina == "Calidad de datos":

    mostrar_calidad()

# ==========================================
# HISTORIAL DE ACTUALIZACIONES
# ==========================================

elif pagina == "Historial de actualizaciones":

    if not BD.exists():

        st.info(
            "Primero debe crear la base de datos."
        )

    else:

        mostrar_historial()

# ==========================================
# ACERCA DEL PROYECTO
# ==========================================

elif pagina == "Acerca del proyecto":

    st.subheader("CyberWatch 2.0")

    st.markdown("""
### Vulnerability Intelligence System

Plataforma académica de inteligencia
de vulnerabilidades desarrollada mediante
un proceso ETL.

### Objetivo

Integrar información de diferentes fuentes
para analizar vulnerabilidades conocidas,
su severidad y prioridad de atención.

### Funcionalidades

- Dashboard interactivo.
- Explorador de vulnerabilidades.
- Inteligencia de amenazas.
- Consulta CVE mediante API.
- Generación de reportes Excel y CSV.
- Centro de calidad de datos.
- Historial de actualizaciones.
- Monitoreo ETL en tiempo real.
- Almacenamiento persistente en SQLite.

### Tecnologías utilizadas

- Python
- Pandas
- SQLite
- Requests
- Streamlit
- Plotly
- Matplotlib
- OpenPyXL

### Fuentes de información

- CISA Known Exploited Vulnerabilities.
- NIST National Vulnerability Database.

### Proceso ETL

**Extract:** obtención de datos desde
SQLite y la API pública de NVD.

**Transform:** limpieza, validación,
integración y cálculo de indicadores.

**Load:** almacenamiento de resultados
en SQLite, CSV y Excel.

### Limitaciones

Los resultados corresponden a la muestra
procesada y no representan necesariamente
todo el catálogo de vulnerabilidades.

La prioridad calculada es orientativa y
no sustituye una evaluación de riesgos.

Ransomware desconocido no significa
ausencia de ransomware.

La inclusión en KEV no representa
la fecha del primer ataque.

La consulta NVD depende de la disponibilidad
de internet y del servicio externo.

### Contexto académico

Universidad Latina de Costa Rica

Ingeniería en Sistemas

BIS08 - Estructuras de Datos

Proyecto 2 - De los datos crudos
al reporte final.
""")

    st.link_button(
        "Catálogo oficial CISA",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    )

    st.link_button(
        "National Vulnerability Database",
        "https://nvd.nist.gov/"
    )

# ==========================================
# PIE DE PAGINA
# ==========================================

st.divider()

st.caption(
    "CYBERWATCH 2.0 | Vulnerability Intelligence "
    "System | Proyecto académico BIS08"
)
