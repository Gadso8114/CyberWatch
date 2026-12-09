
import streamlit as st
import requests
import re
import sqlite3
import plotly.graph_objects as go

from pathlib import Path

BASE = Path(__file__).resolve().parent
BD = BASE / "data" / "cyberwatch.db"

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def mostrar_consulta():

    st.title("Buscador de vulnerabilidades")

    st.caption(
        "CYBERWATCH | LIVE VULNERABILITY INTELLIGENCE"
    )

    st.info(
        "Consulta cualquier vulnerabilidad directamente "
        "desde la API oficial de NVD."
    )

    cve_id = st.text_input(
        "Código de vulnerabilidad",
        placeholder="CVE-2021-44228"
    ).strip().upper()

    if st.button(
        "Consultar vulnerabilidad",
        type="primary"
    ):

        if not re.fullmatch(
            r"CVE-\d{4}-\d{4,}", cve_id
        ):
            st.warning("Ingrese un código CVE válido.")
            return

        try:

            with st.spinner("Consultando API de NVD..."):

                respuesta = requests.get(
                    URL,
                    params={"cveId": cve_id},
                    timeout=30
                )

                respuesta.raise_for_status()

                datos = respuesta.json()

            vulnerabilidades = datos.get(
                "vulnerabilities", []
            )

            if not vulnerabilidades:
                st.warning(
                    "No se encontró la vulnerabilidad."
                )
                return

            cve = vulnerabilidades[0]["cve"]

            st.success("Vulnerabilidad encontrada")

            st.subheader(cve["id"])

            metricas = cve.get("metrics", {})

            cvss = None
            severidad = "SIN CLASIFICAR"
            version = "No disponible"

            for clave in [
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2"
            ]:

                opciones = metricas.get(clave, [])

                if opciones:

                    metrica = next(
                        (
                            m for m in opciones
                            if m.get("type") == "Primary"
                        ),
                        opciones[0]
                    )

                    detalle = metrica.get(
                        "cvssData", {}
                    )

                    cvss = detalle.get("baseScore")

                    severidad = detalle.get(
                        "baseSeverity",
                        metrica.get(
                            "baseSeverity",
                            "SIN CLASIFICAR"
                        )
                    )

                    version = detalle.get(
                        "version",
                        "No disponible"
                    )

                    break

            traducciones = {
                "CRITICAL": "CRITICA",
                "HIGH": "ALTA",
                "MEDIUM": "MEDIA",
                "LOW": "BAJA",
                "NONE": "NINGUNA"
            }

            severidad = traducciones.get(
                severidad, severidad
            )

            colores = {
                "CRITICA": "#ef4444",
                "ALTA": "#f97316",
                "MEDIA": "#eab308",
                "BAJA": "#22c55e"
            }

            color = colores.get(
                severidad, "#64748b"
            )

            c1, c2, c3 = st.columns(3)

            c1.metric(
                "CVSS",
                cvss if cvss is not None
                else "No disponible"
            )

            c2.metric("Severidad", severidad)

            c3.metric("Versión CVSS", version)

            izquierda, derecha = st.columns(2)

            with izquierda:

                if cvss is not None:

                    grafico = go.Figure(
                        go.Indicator(
                            mode="gauge+number",
                            value=cvss,
                            title={
                                "text": "Puntuación CVSS"
                            },
                            gauge={
                                "axis": {
                                    "range": [0, 10]
                                },
                                "bar": {
                                    "color": color
                                },
                                "steps": [
                                    {
                                        "range": [0, 4],
                                        "color": "#14532d"
                                    },
                                    {
                                        "range": [4, 7],
                                        "color": "#713f12"
                                    },
                                    {
                                        "range": [7, 9],
                                        "color": "#7c2d12"
                                    },
                                    {
                                        "range": [9, 10],
                                        "color": "#7f1d1d"
                                    }
                                ]
                            }
                        )
                    )

                    grafico.update_layout(
                        template="plotly_dark",
                        paper_bgcolor="rgba(0,0,0,0)",
                        height=300
                    )

                    st.plotly_chart(
                        grafico,
                        use_container_width=True
                    )

                else:
                    st.info(
                        "No existe puntuación CVSS disponible."
                    )

            with derecha:

                st.subheader("Información general")

                st.write(
                    "**Fecha de publicación:**",
                    cve.get("published", "")[:10]
                )

                st.write(
                    "**Última modificación:**",
                    cve.get("lastModified", "")[:10]
                )

                st.write(
                    "**Estado NVD:**",
                    cve.get("vulnStatus", "Desconocido")
                )

            st.divider()

            st.subheader("Descripción")

            descripciones = cve.get(
                "descriptions", []
            )

            descripcion = next(
                (
                    d["value"] for d in descripciones
                    if d.get("lang") == "es"
                ),
                None
            )

            if descripcion is None:

                descripcion = next(
                    (
                        d["value"] for d in descripciones
                        if d.get("lang") == "en"
                    ),
                    "Sin descripción disponible"
                )

            st.write(descripcion)

            st.divider()

            st.subheader("Inteligencia de amenazas CISA")

            if BD.exists():

                with sqlite3.connect(BD) as conn:

                    resultado = conn.execute(
                        """
                        SELECT ransomware, fecha_agregado,
                               fecha_limite, accion_requerida
                        FROM vulnerabilidades
                        WHERE cve_id = ?
                        """,
                        (cve_id,)
                    ).fetchone()

                if resultado:

                    st.warning(
                        "El CVE está registrado en el "
                        "catálogo CISA KEV local."
                    )

                    st.write(
                        "**Uso conocido en ransomware:**",
                        resultado[0]
                    )

                    st.write(
                        "**Fecha de incorporación:**",
                        resultado[1]
                    )

                    st.write(
                        "**Fecha límite CISA:**",
                        resultado[2]
                    )

                    st.write(
                        "**Acción requerida:**",
                        resultado[3]
                    )

                else:

                    st.info(
                        "No aparece en el catálogo "
                        "CISA KEV almacenado localmente."
                    )

            st.divider()

            st.subheader("Referencias oficiales")

            st.link_button(
                "Ver vulnerabilidad en NVD",
                f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            )

        except requests.exceptions.Timeout:

            st.error(
                "La API excedió el tiempo de espera."
            )

        except requests.exceptions.RequestException as error:

            st.error(
                f"Error de conexión: {error}"
            )

        except Exception as error:

            st.error(
                f"Error al procesar los datos: {error}"
            )
