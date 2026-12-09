
import pandas as pd
import streamlit as st
import plotly.express as px
import sqlite3
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent
BD = BASE / "data" / "cyberwatch.db"
API = BASE / "data" / "datos_nvd.csv"
FINAL = BASE / "resultados" / "cyberwatch_final.csv"


def mostrar_calidad():

    st.title("Centro de calidad de datos")

    st.caption(
        "CYBERWATCH | DATA QUALITY CENTER"
    )

    if not API.exists() or not FINAL.exists() or not BD.exists():
        st.error("Primero debe ejecutar el pipeline ETL.")
        return

    df_api = pd.read_csv(API)
    df = pd.read_csv(FINAL)

    with sqlite3.connect(BD) as conn:
        objetivo = pd.read_sql_query(
            """
            SELECT cve_id
            FROM vulnerabilidades
            ORDER BY fecha_agregado DESC, cve_id
            LIMIT 100
            """,
            conn
        )

    consultados = len(objetivo)

    ids_api = set(
        df_api["cve_id"].dropna().str.strip().str.upper()
    )

    ids_objetivo = set(
        objetivo["cve_id"].dropna().str.strip().str.upper()
    )

    obtenidos = len(ids_objetivo & ids_api)
    faltantes = ids_objetivo - ids_api

    no_obtenidos = len(faltantes)

    tasa = (
        obtenidos / consultados * 100
        if consultados > 0 else 0
    )

    duplicados = int(df["cve_id"].duplicated().sum())

    cvss = pd.to_numeric(
        df["cvss"], errors="coerce"
    )

    sin_cvss = int(cvss.isna().sum())

    cvss_invalidos = int(
        (cvss.notna() & ~cvss.between(0, 10)).sum()
    )

    dias = pd.to_numeric(
        df["dias_hasta_kev"], errors="coerce"
    )

    fechas_invalidas = int(
        (dias.isna() | (dias < 0)).sum()
    )

    # Indicadores principales

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("CVEs objetivo", consultados)
    c2.metric("Obtenidos", obtenidos)
    c3.metric("No obtenidos", no_obtenidos)
    c4.metric("Cobertura", f"{tasa:.1f}%")

    st.progress(tasa / 100)

    if tasa >= 95:
        st.success("Cobertura de extracción alta.")
    elif tasa >= 80:
        st.warning("Cobertura de extracción moderada.")
    else:
        st.error("Cobertura de extracción baja.")

    st.divider()

    # Validación de calidad

    st.subheader("Validación de registros")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Registros finales", len(df))
    c2.metric("Duplicados", duplicados)
    c3.metric("Sin CVSS", sin_cvss)
    c4.metric("Fechas por revisar", fechas_invalidas)

    controles = pd.DataFrame({
        "Control": [
            "CVEs duplicados",
            "CVSS faltantes",
            "CVSS fuera de rango",
            "Fechas por revisar",
            "CVEs no obtenidos"
        ],
        "Incidencias": [
            duplicados,
            sin_cvss,
            cvss_invalidos,
            fechas_invalidas,
            no_obtenidos
        ]
    })

    controles["Estado"] = controles["Incidencias"].apply(
        lambda x: "Correcto" if x == 0 else "Revisar"
    )

    izquierda, derecha = st.columns(2)

    with izquierda:

        grafico = px.pie(
            names=["Obtenidos", "No obtenidos"],
            values=[obtenidos, no_obtenidos],
            hole=0.72,
            title="Cobertura de extracción",
            color=["Obtenidos", "No obtenidos"],
            color_discrete_map={
                "Obtenidos": "#22c55e",
                "No obtenidos": "#ef4444"
            }
        )

        grafico.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)"
        )

        st.plotly_chart(
            grafico,
            use_container_width=True
        )

    with derecha:

        st.markdown("#### Controles de calidad")

        st.dataframe(
            controles,
            use_container_width=True,
            hide_index=True
        )

    st.divider()

    # Vulnerabilidades pendientes

    st.subheader("Vulnerabilidades no recuperadas")

    if faltantes:

        pendientes = pd.DataFrame({
            "CVE": sorted(faltantes),
            "Estado": "Pendiente de consulta"
        })

        st.warning(
            f"Existen {len(faltantes)} CVEs "
            "sin información recuperada."
        )

        st.dataframe(
            pendientes,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.success("Todos los CVEs objetivo fueron recuperados.")

    # Valores faltantes

    st.subheader("Valores faltantes por columna")

    nulos = df.isna().sum().reset_index()
    nulos.columns = ["Columna", "Valores faltantes"]

    nulos = nulos[
        nulos["Valores faltantes"] > 0
    ]

    if not nulos.empty:

        grafico_nulos = px.bar(
            nulos,
            x="Valores faltantes",
            y="Columna",
            orientation="h",
            title="Análisis de datos faltantes",
            color_discrete_sequence=["#f59e0b"]
        )

        grafico_nulos.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)"
        )

        st.plotly_chart(
            grafico_nulos,
            use_container_width=True
        )

    else:
        st.success("No se detectaron valores nulos.")

    st.divider()

    fecha = datetime.fromtimestamp(
        FINAL.stat().st_mtime
    )

    st.caption(
        "Última modificación del reporte: "
        + fecha.strftime("%d/%m/%Y %H:%M:%S")
    )

    st.download_button(
        label="Descargar auditoría de calidad",
        data=controles.to_csv(
            index=False
        ).encode("utf-8-sig"),
        file_name="auditoria_calidad.csv",
        mime="text/csv"
    )

