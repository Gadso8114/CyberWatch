
import sqlite3
import pandas as pd
from pathlib import Path
from datetime import datetime
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

BASE = Path(__file__).resolve().parent
RESULTADOS = BASE / "resultados"
BD = BASE / "data" / "cyberwatch.db"
ENTRADA = RESULTADOS / "datos_transformados.csv"

print("=" * 60)
print("CYBERWATCH - VULNERABILITY INTELLIGENCE")
print("LOAD - ALMACENAMIENTO FINAL")
print("=" * 60)

# 1. Verificar archivo de entrada

if not ENTRADA.exists():
    raise SystemExit(
        "ERROR: Primero debe ejecutar transform.py"
    )

df = pd.read_csv(
    ENTRADA,
    encoding="utf-8-sig"
)

if df.empty:
    raise SystemExit("ERROR: No existen datos para guardar.")

print(f"\nRegistros recibidos: {len(df)}")

# 2. Registrar fecha de actualizacion

df["fecha_actualizacion"] = datetime.now().strftime(
    "%Y-%m-%d %H:%M:%S"
)

# 3. Guardar en SQLite

with sqlite3.connect(BD) as conn:

    df.to_sql(
        "vulnerabilidades_analizadas",
        conn,
        if_exists="replace",
        index=False
    )

    cantidad = conn.execute(
        "SELECT COUNT(*) FROM vulnerabilidades_analizadas"
    ).fetchone()[0]

print(f"Registros guardados en SQLite: {cantidad}")

# 4. Guardar archivo CSV final

archivo_csv = RESULTADOS / "cyberwatch_final.csv"

df.to_csv(
    archivo_csv,
    index=False,
    encoding="utf-8-sig"
)

print(f"CSV generado: {archivo_csv.name}")

# 5. Crear resumen de severidad

resumen_severidad = (
    df["severidad"]
    .value_counts()
    .rename_axis("Severidad")
    .reset_index(name="Cantidad")
)

resumen_severidad["Porcentaje (%)"] = (
    resumen_severidad["Cantidad"] / len(df) * 100
).round(2)

# 6. Crear resumen por fabricante

resumen_fabricantes = (
    df.groupby("fabricante")
    .size()
    .reset_index(name="Cantidad")
    .sort_values("Cantidad", ascending=False)
)

# 7. Crear resumen de ransomware

resumen_ransomware = (
    df["ransomware"]
    .value_counts()
    .rename_axis("Ransomware")
    .reset_index(name="Cantidad")
)

# 8. Exportar a Excel

archivo_excel = RESULTADOS / "CyberWatch_Reporte.xlsx"

with pd.ExcelWriter(
    archivo_excel,
    engine="openpyxl"
) as writer:

    df.to_excel(
        writer,
        sheet_name="Vulnerabilidades",
        index=False
    )

    resumen_severidad.to_excel(
        writer,
        sheet_name="Severidad",
        index=False
    )

    resumen_fabricantes.to_excel(
        writer,
        sheet_name="Fabricantes",
        index=False
    )

    resumen_ransomware.to_excel(
        writer,
        sheet_name="Ransomware",
        index=False
    )

    # 9. Diseno profesional del Excel

    colores = {
        "CRITICA": "DC2626",
        "ALTA": "EA580C",
        "MEDIA": "EAB308",
        "BAJA": "16A34A",
        "URGENTE": "DC2626",
        "REVISAR": "2563EB",
        "REQUIERE EVALUACION": "64748B"
    }

    for hoja in writer.book.worksheets:

        hoja.freeze_panes = "A2"
        hoja.auto_filter.ref = hoja.dimensions
        hoja.sheet_view.showGridLines = False

        # Encabezados

        for celda in hoja[1]:

            celda.fill = PatternFill(
                "solid",
                fgColor="0F172A"
            )

            celda.font = Font(
                color="FFFFFF",
                bold=True,
                size=11
            )

            celda.alignment = Alignment(
                horizontal="center",
                vertical="center"
            )

        hoja.row_dimensions[1].height = 30

        # Formato de filas

        for fila in hoja.iter_rows(min_row=2):

            for celda in fila:

                fondo = (
                    "F1F5F9"
                    if celda.row % 2 == 0
                    else "FFFFFF"
                )

                celda.fill = PatternFill(
                    "solid",
                    fgColor=fondo
                )

                celda.alignment = Alignment(
                    vertical="center"
                )

                encabezado = str(
                    hoja.cell(1, celda.column).value
                ).lower()

                valor = str(celda.value).upper()

                if (
                    encabezado in ["severidad", "prioridad"]
                    and valor in colores
                ):

                    celda.fill = PatternFill(
                        "solid",
                        fgColor=colores[valor]
                    )

                    celda.font = Font(
                        color="000000" if valor == "MEDIA"
                        else "FFFFFF",
                        bold=True
                    )

        # Ajustar ancho de columnas

        for columna in hoja.columns:

            ancho = max(
                len(str(celda.value or ""))
                for celda in columna
            )

            letra = get_column_letter(
                columna[0].column
            )

            hoja.column_dimensions[letra].width = min(
                max(ancho + 4, 15),
                65
            )

print(f"Excel generado: {archivo_excel.name}")

# 10. Mostrar resumen final

print("\n=== RESUMEN DE SEVERIDAD ===")
print(resumen_severidad.to_string(index=False))

print("\n=== ARCHIVOS GENERADOS ===")
print(archivo_csv)
print(archivo_excel)

print("\n" + "=" * 60)
print("LOAD FINALIZADO CORRECTAMENTE")
print("=" * 60)
