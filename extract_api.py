
import requests
import pandas as pd
import sqlite3
import time
from pathlib import Path

# ==========================================
# CONFIGURACION
# ==========================================

BASE = Path(__file__).resolve().parent

DATA = BASE / "data"
BD = DATA / "cyberwatch.db"

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

LIMITE = 100
TIEMPO_ESPERA = 6.5

DATA.mkdir(exist_ok=True)

# ==========================================
# ENCABEZADO
# ==========================================

print("=" * 60)
print("CYBERWATCH 2.0")
print("VULNERABILITY INTELLIGENCE SYSTEM")
print("EXTRACT - API PUBLICA NVD")
print("=" * 60)

inicio = time.monotonic()

# ==========================================
# VALIDAR BASE DE DATOS
# ==========================================

if not BD.exists():

    print("ERROR: No existe la base de datos.")
    print("Ejecute primero crear_bd.py")

    raise SystemExit(1)

# ==========================================
# EXTRAER CVES DESDE SQLITE
# ==========================================

try:

    with sqlite3.connect(BD) as conn:

        consulta = """
        SELECT cve_id
        FROM vulnerabilidades
        ORDER BY fecha_agregado DESC, cve_id
        LIMIT ?
        """

        datos_sql = pd.read_sql_query(
            consulta,
            conn,
            params=(LIMITE,)
        )

except Exception as error:

    print(f"Error consultando SQLite: {error}")

    raise SystemExit(1)

total = len(datos_sql)

if total == 0:

    print("No existen vulnerabilidades para consultar.")

    raise SystemExit(1)

# ==========================================
# CONTADORES
# ==========================================

registros = []
errores = []

exitosos = 0
fallidos = 0

print("\nConsultando API de NVD...")
print(f"Vulnerabilidades a consultar: {total}")

# ==========================================
# FUNCION PARA EXTRAER METRICAS CVSS
# ==========================================

def obtener_cvss(cve):

    metricas = cve.get("metrics", {})

    puntuacion = None
    severidad = "SIN CLASIFICAR"
    version_cvss = None

    versiones = [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ]

    for version in versiones:

        opciones = metricas.get(version, [])

        if opciones:

            metrica = next(
                (
                    m for m in opciones
                    if m.get("type") == "Primary"
                ),
                opciones[0]
            )

            cvss = metrica.get("cvssData", {})

            puntuacion = cvss.get("baseScore")

            severidad = cvss.get(
                "baseSeverity",
                metrica.get(
                    "baseSeverity",
                    "SIN CLASIFICAR"
                )
            )

            version_cvss = cvss.get("version")

            break

    return puntuacion, severidad, version_cvss


# ==========================================
# CONSULTAR API NVD
# ==========================================

with requests.Session() as sesion:

    sesion.headers.update({
        "Accept": "application/json",
        "User-Agent": "CyberWatch-Academic-Project/2.0"
    })

    for i, cve_id in enumerate(datos_sql["cve_id"]):

        print("\n" + "-" * 60)

        print(f"Consultando: {cve_id}")

        print(f"Consulta numero: {i + 1} de {total}")

        try:

            respuesta = sesion.get(
                URL,
                params={"cveId": cve_id},
                timeout=30
            )

            respuesta.raise_for_status()

            datos = respuesta.json()

            vulnerabilidades = datos.get(
                "vulnerabilities",
                []
            )

            # Buscar exactamente el CVE solicitado

            cve = next(
                (
                    elemento["cve"]
                    for elemento in vulnerabilidades
                    if elemento.get("cve", {}).get("id")
                    == cve_id
                ),
                None
            )

            if cve is None:

                print("Sin informacion disponible")

                fallidos += 1

                errores.append({
                    "cve_id": cve_id,
                    "motivo": "Sin informacion en NVD"
                })

            else:

                (
                    puntuacion,
                    severidad,
                    version_cvss
                ) = obtener_cvss(cve)

                registros.append({
                    "cve_id": cve.get("id"),

                    "fecha_publicacion":
                        cve.get("published"),

                    "ultima_modificacion":
                        cve.get("lastModified"),

                    "cvss": puntuacion,

                    "severidad": severidad,

                    "version_cvss": version_cvss
                })

                exitosos += 1

                print(f"CVSS: {puntuacion}")
                print(f"Severidad: {severidad}")
                print(f"Version CVSS: {version_cvss}")
                print("Estado: CONSULTA EXITOSA")

        except requests.exceptions.Timeout:

            motivo = "Tiempo de espera agotado"

            print(f"Error consultando {cve_id}: {motivo}")

            fallidos += 1

            errores.append({
                "cve_id": cve_id,
                "motivo": motivo
            })

        except (
            requests.RequestException,
            ValueError,
            KeyError,
            TypeError
        ) as error:

            print(f"Error consultando {cve_id}: {error}")

            fallidos += 1

            errores.append({
                "cve_id": cve_id,
                "motivo": str(error)
            })

        # ==================================
        # MOSTRAR PROGRESO
        # ==================================

        procesados = i + 1

        porcentaje = procesados / total * 100

        transcurrido = int(
            time.monotonic() - inicio
        )

        minutos, segundos = divmod(
            transcurrido,
            60
        )

        print(f"Procesados: {procesados}/{total}")
        print(f"Obtenidos: {exitosos}")
        print(f"No obtenidos: {fallidos}")
        print(f"Progreso: {porcentaje:.1f}%")

        print(
            f"Tiempo transcurrido: "
            f"{minutos:02d}:{segundos:02d}"
        )

        # ==================================
        # CONTROL DE PETICIONES
        # ==================================

        if i < total - 1:

            print("Esperando siguiente consulta...")

            time.sleep(TIEMPO_ESPERA)

# ==========================================
# GUARDAR REGISTRO DE ERRORES
# ==========================================

df_errores = pd.DataFrame(
    errores,
    columns=["cve_id", "motivo"]
)

archivo_errores = DATA / "errores_nvd.csv"

df_errores.to_csv(
    archivo_errores,
    index=False,
    encoding="utf-8-sig"
)

# ==========================================
# CONVERTIR JSON A DATAFRAME
# ==========================================

df_api = pd.DataFrame(registros)

if df_api.empty:

    print("\nNo se obtuvieron registros de la API.")

    print("Revise la conexion a internet.")

    print(f"Registro de errores: {archivo_errores}")

    raise SystemExit(1)

# ==========================================
# VALIDACION DE DATOS
# ==========================================

df_api = df_api.drop_duplicates(
    subset=["cve_id"]
)

df_api["cvss"] = pd.to_numeric(
    df_api["cvss"],
    errors="coerce"
)

# ==========================================
# GUARDAR RESULTADOS
# ==========================================

archivo = DATA / "datos_nvd.csv"

archivo_temporal = DATA / "datos_nvd_temporal.csv"

df_api.to_csv(
    archivo_temporal,
    index=False,
    encoding="utf-8-sig"
)

archivo_temporal.replace(archivo)

# ==========================================
# MOSTRAR RESULTADOS
# ==========================================

print("\n=== DATOS EXTRAIDOS DE LA API ===")

print(
    df_api[
        [
            "cve_id",
            "cvss",
            "severidad",
            "version_cvss"
        ]
    ].to_string(index=False)
)

# ==========================================
# RESUMEN FINAL
# ==========================================

transcurrido = int(
    time.monotonic() - inicio
)

minutos, segundos = divmod(
    transcurrido,
    60
)

obtenidos = len(df_api)

no_obtenidos = total - obtenidos

cobertura = obtenidos / total * 100

print("\n" + "=" * 60)
print("RESUMEN FINAL DE EXTRACCION")
print("=" * 60)

print(f"Registros consultados: {total}")

print(f"Registros obtenidos: {obtenidos}")

print(f"Registros no obtenidos: {no_obtenidos}")

print(f"Cobertura de extraccion: {cobertura:.2f}%")

print(
    f"Tiempo total: "
    f"{minutos:02d}:{segundos:02d}"
)

print(f"Archivo generado: {archivo}")

print(f"Registro de errores: {archivo_errores}")

print("\nEXTRACCION API FINALIZADA")
print("=" * 60)
