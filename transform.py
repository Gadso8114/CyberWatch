
import sqlite3
import pandas as pd
from pathlib import Path

# Rutas del proyecto
BASE = Path(__file__).resolve().parent
BD = BASE / "data" / "cyberwatch.db"
API = BASE / "data" / "datos_nvd.csv"
RESULTADOS = BASE / "resultados"

RESULTADOS.mkdir(exist_ok=True)

print("=" * 60)
print("CYBERWATCH - VULNERABILITY INTELLIGENCE")
print("TRANSFORM - COMBINACION Y LIMPIEZA")
print("=" * 60)

# Verificar archivos

if not BD.exists():
    raise SystemExit("ERROR: No se encuentra cyberwatch.db")

if not API.exists():
    raise SystemExit("ERROR: No se encuentra datos_nvd.csv")

# 1. Extraccion desde SQLite

with sqlite3.connect(BD) as conn:

    consulta = """
    SELECT
        v.cve_id,
        f.nombre AS fabricante,
        p.nombre AS producto,
        v.nombre AS vulnerabilidad,
        v.fecha_agregado,
        v.descripcion,
        v.accion_requerida,
        v.fecha_limite,
        v.ransomware
    FROM vulnerabilidades v
    JOIN productos p
        ON v.id_producto = p.id_producto
    JOIN fabricantes f
        ON p.id_fabricante = f.id_fabricante
    """

    df_sql = pd.read_sql_query(consulta, conn)

print(f"\nRegistros SQL: {len(df_sql)}")

# 2. Leer datos obtenidos de la API

df_api = pd.read_csv(API, encoding="utf-8-sig")

print(f"Registros API: {len(df_api)}")

# 3. Limpieza de identificadores

df_sql = df_sql.dropna(subset=["cve_id"])
df_api = df_api.dropna(subset=["cve_id"])

df_sql["cve_id"] = (
    df_sql["cve_id"].str.strip().str.upper()
)

df_api["cve_id"] = (
    df_api["cve_id"].str.strip().str.upper()
)

df_sql = df_sql.drop_duplicates(subset=["cve_id"])
df_api = df_api.drop_duplicates(subset=["cve_id"])

# 4. Combinar SQL con API

df = pd.merge(
    df_sql,
    df_api,
    on="cve_id",
    how="inner",
    validate="one_to_one"
)

print(f"\nRegistros combinados: {len(df)}")

if df.empty:
    raise SystemExit("No existen registros coincidentes.")

# 5. Limpieza de fechas

columnas_fecha = [
    "fecha_agregado",
    "fecha_publicacion",
    "fecha_limite",
    "ultima_modificacion"
]

for columna in columnas_fecha:

    df[columna] = pd.to_datetime(
        df[columna],
        errors="coerce",
        utc=True,
        format="mixed"
    ).dt.tz_convert(None)

# 6. Validacion de puntuaciones CVSS

df["cvss"] = pd.to_numeric(
    df["cvss"],
    errors="coerce"
)

df.loc[
    ~df["cvss"].between(0, 10),
    "cvss"
] = float("nan")

df["severidad"] = (
    df["severidad"]
    .fillna("SIN CLASIFICAR")
    .str.strip()
    .str.upper()
)

traducciones = {
    "CRITICAL": "CRITICA",
    "HIGH": "ALTA",
    "MEDIUM": "MEDIA",
    "LOW": "BAJA",
    "NONE": "NINGUNA"
}

df["severidad"] = df["severidad"].replace(
    traducciones
)

df.loc[
    df["cvss"].isna(),
    "severidad"
] = "SIN CLASIFICAR"

# 7. Columnas calculadas

df["dias_hasta_kev"] = (
    df["fecha_agregado"].dt.normalize()
    - df["fecha_publicacion"].dt.normalize()
).dt.days

df["fechas_por_revisar"] = (
    df["dias_hasta_kev"].isna()
    | (df["dias_hasta_kev"] < 0)
)

df["dias_plazo_cisa"] = (
    df["fecha_limite"]
    - df["fecha_agregado"]
).dt.days

# 8. Clasificacion de ransomware

df["ransomware"] = (
    df["ransomware"]
    .fillna("Unknown")
    .str.strip()
    .str.upper()
    .replace({
        "KNOWN": "CONOCIDO",
        "UNKNOWN": "DESCONOCIDO"
    })
)

# 9. Prioridad orientativa

def calcular_prioridad(fila):

    if fila["severidad"] == "CRITICA":
        return "URGENTE"

    if (
        fila["ransomware"] == "CONOCIDO"
        or fila["severidad"] == "ALTA"
    ):
        return "ALTA"

    if pd.isna(fila["cvss"]):
        return "REQUIERE EVALUACION"

    return "REVISAR"


df["prioridad"] = df.apply(
    calcular_prioridad,
    axis=1
)

# 10. Validacion de resultados

assert df["cve_id"].is_unique

print("\n=== DATOS COMBINADOS ===")

columnas = [
    "cve_id",
    "fabricante",
    "producto",
    "cvss",
    "severidad",
    "dias_hasta_kev",
    "prioridad"
]

print(df[columnas].to_string(index=False))

print("\n=== VALIDACION DE DATOS ===")

print(f"Registros finales: {len(df)}")

print(
    "Duplicados:",
    df["cve_id"].duplicated().sum()
)

print(
    "Registros sin CVSS:",
    df["cvss"].isna().sum()
)

print(
    "Fechas por revisar:",
    df["fechas_por_revisar"].sum()
)

print("\n=== DISTRIBUCION DE SEVERIDAD ===")

print(df["severidad"].value_counts())

# 11. Guardar datos transformados

archivo = RESULTADOS / "datos_transformados.csv"

df.to_csv(
    archivo,
    index=False,
    encoding="utf-8-sig"
)

print(f"\nArchivo generado: {archivo}")

print("\n" + "=" * 60)
print("TRANSFORMACION FINALIZADA CORRECTAMENTE")
print("=" * 60)

