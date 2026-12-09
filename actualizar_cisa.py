
import requests
import pandas as pd
from pathlib import Path
from io import BytesIO
from datetime import datetime

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"

DATA.mkdir(exist_ok=True)

ARCHIVO = DATA / "cisa_kev.csv"

URL = (
    "https://raw.githubusercontent.com/"
    "cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.csv"
)

print("=" * 60)
print("CYBERWATCH - ACTUALIZACION CISA KEV")
print("=" * 60)

try:

    print("\nConsultando catalogo oficial CISA...")

    respuesta = requests.get(
        URL,
        timeout=60
    )

    respuesta.raise_for_status()

    print("Conexion exitosa.")
    print(f"Codigo HTTP: {respuesta.status_code}")

    df = pd.read_csv(
        BytesIO(respuesta.content),
        encoding="utf-8-sig"
    )

    columnas_requeridas = [
        "cveID",
        "vendorProject",
        "product",
        "vulnerabilityName",
        "dateAdded",
        "shortDescription",
        "requiredAction",
        "dueDate",
        "knownRansomwareCampaignUse"
    ]

    faltantes = [
        columna
        for columna in columnas_requeridas
        if columna not in df.columns
    ]

    if faltantes:
        raise ValueError(
            f"Columnas faltantes: {faltantes}"
        )

    if df.empty:
        raise ValueError("El catalogo esta vacio.")

    cantidad_original = len(df)

    df = df.dropna(
        subset=["cveID", "vendorProject", "product"]
    )

    df["cveID"] = (
        df["cveID"].str.strip().str.upper()
    )

    df = df.drop_duplicates(
        subset=["cveID"]
    )

    if df.empty:
        raise ValueError("No existen registros validos.")

    anteriores = 0
    nuevos = len(df)

    if ARCHIVO.exists():

        anterior = pd.read_csv(
            ARCHIVO,
            encoding="utf-8-sig"
        )

        anteriores = len(anterior)

        nuevos = len(
            set(df["cveID"])
            - set(anterior["cveID"])
        )

    temporal = DATA / "cisa_temporal.csv"

    df.to_csv(
        temporal,
        index=False,
        encoding="utf-8-sig"
    )

    temporal.replace(ARCHIVO)

    print("\n=== RESULTADOS ===")
    print(f"Registros anteriores: {anteriores}")
    print(f"Registros descargados: {cantidad_original}")
    print(f"Registros validos: {len(df)}")
    print(f"Nuevos CVE detectados: {nuevos}")

    print(
        "Fecha de actualizacion:",
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

    print(f"\nArchivo actualizado: {ARCHIVO}")

    print("\nACTUALIZACION FINALIZADA CORRECTAMENTE")

except Exception as error:

    print(f"\nERROR: {error}")
    print("No se completo la actualizacion.")

    raise SystemExit(1)
