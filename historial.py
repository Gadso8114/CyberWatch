
import sqlite3
import pandas as pd
import streamlit as st
import plotly.express as px

from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent
BD = BASE / "data" / "cyberwatch.db"
FINAL = BASE / "resultados" / "cyberwatch_final.csv"


def crear_historial():

    with sqlite3.connect(BD) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS historial_actualizaciones (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fecha TEXT NOT NULL,
                registros INTEGER,
                criticas INTEGER,
                altas INTEGER,
                estado TEXT,
                detalle TEXT
            )
        """)


def registrar_actualizacion(
    estado="EXITOSO",
    detalle="Pipeline ETL completado"
):

    crear_historial()

    registros = None
    criticas = None
    altas = None

    if estado == "EXITOSO" and FINAL.exists():

        df = pd.read_csv(FINAL)

        registros = len(df)

        criticas = int(
            (df["severidad"] == "CRITICA").sum()
        )

        altas = int(
            (df["severidad"] == "ALTA").sum()
        )

    fecha = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    with sqlite3.connect(BD) as conn:

        conn.execute("""
            INSERT INTO historial_actualizaciones
            (
                fecha,
                registros,
                criticas,
                altas,
                estado,
                detalle
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            fecha,
            registros,
            criticas,
            altas,
            estado,
            detalle
        ))


def mostrar_historial():

    crear_historial()

    st.title("Historial de actualizaciones")

    st.caption(
        "CYBERWATCH | UPDATE HISTORY CENTER"
    )

    with sqlite3.connect(BD) as conn:

        df = pd.read_sql_query("""
            SELECT *
            FROM historial_actualizaciones
            ORDER BY id DESC
        """, conn)

    if df.empty:

        st.info(
            "Todavía no existen actualizaciones registradas."
        )

        return

    exitosas = df[df["estado"] == "EXITOSO"]

    total = len(df)

    correctas = len(exitosas)

    fallidas = int(
        (df["estado"] == "FALLIDO").sum()
    )

    ultimo = (
        int(exitosas.iloc[0]["registros"])
        if not exitosas.empty
        and pd.notna(exitosas.iloc[0]["registros"])
        else 0
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Actualizaciones", total)
    c2.metric("Exitosas", correctas)
    c3.metric("Fallidas", fallidas)
    c4.metric("Últimos registros", ultimo)

    st.divider()

    st.subheader("Historial de procesamiento")

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    if not exitosas.empty:

        st.subheader("Evolución de vulnerabilidades")

        datos = exitosas.sort_values("id")

        grafico = px.line(
            datos,
            x="fecha",
            y=["registros", "criticas", "altas"],
            markers=True,
            title="Registros por actualización",
            labels={
                "fecha": "Fecha",
                "value": "Vulnerabilidades",
                "variable": "Indicador"
            },
            color_discrete_sequence=[
                "#38bdf8",
                "#ef4444",
                "#f59e0b"
            ]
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

    st.download_button(
        label="Descargar historial",
        data=df.to_csv(
            index=False
        ).encode("utf-8-sig"),
        file_name="historial_cyberwatch.csv",
        mime="text/csv"
    )


if __name__ == "__main__":

    crear_historial()

    print("Tabla de historial creada correctamente.")
