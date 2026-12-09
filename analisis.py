
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

BASE = Path(__file__).resolve().parent
RESULTADOS = BASE / "resultados"
GRAFICOS = RESULTADOS / "graficos"
ARCHIVO = RESULTADOS / "cyberwatch_final.csv"

GRAFICOS.mkdir(parents=True, exist_ok=True)

if not ARCHIVO.exists():
    raise SystemExit("Primero debe ejecutar load.py")

df = pd.read_csv(ARCHIVO, encoding="utf-8-sig")

if df.empty:
    raise SystemExit("No existen datos para analizar.")

plt.style.use("dark_background")

print("=" * 60)
print("CYBERWATCH - ANALISIS DE VULNERABILIDADES")
print("=" * 60)

total = len(df)
print(f"\nTotal de vulnerabilidades: {total}")

# PREGUNTA 1
# Fabricantes con mas vulnerabilidades

fabricantes = (
    df["fabricante"]
    .value_counts()
    .head(10)
)

print("\n1. FABRICANTES CON MAS VULNERABILIDADES")
print(fabricantes.to_string())

plt.figure(figsize=(11, 6))

fabricantes.sort_values().plot(
    kind="barh",
    color="#38BDF8"
)

plt.title("Fabricantes con mas vulnerabilidades")
plt.xlabel("Cantidad de vulnerabilidades")
plt.ylabel("Fabricante")
plt.grid(axis="x", alpha=0.15)
plt.tight_layout()

plt.savefig(
    GRAFICOS / "01_fabricantes.png",
    dpi=200
)

plt.close()

# PREGUNTA 2
# Distribucion de severidad

severidad = df["severidad"].value_counts()

altas_criticas = df["severidad"].isin(
    ["ALTA", "CRITICA"]
).sum()

porcentaje = altas_criticas / total * 100

print("\n2. DISTRIBUCION DE SEVERIDAD")
print(severidad.to_string())

print(
    f"Vulnerabilidades altas o criticas: "
    f"{porcentaje:.2f}%"
)

colores = {
    "CRITICA": "#EF4444",
    "ALTA": "#F97316",
    "MEDIA": "#EAB308",
    "BAJA": "#22C55E",
    "SIN CLASIFICAR": "#64748B"
}

plt.figure(figsize=(9, 7))

plt.pie(
    severidad.values,
    labels=severidad.index,
    autopct="%1.1f%%",
    colors=[
        colores.get(s, "#94A3B8")
        for s in severidad.index
    ],
    startangle=90,
    wedgeprops={"width": 0.45}
)

plt.text(
    0, 0,
    str(total),
    ha="center",
    va="center",
    fontsize=30,
    fontweight="bold"
)

plt.title("Distribucion de severidad CVSS")
plt.tight_layout()

plt.savefig(
    GRAFICOS / "02_severidad.png",
    dpi=200
)

plt.close()

# PREGUNTA 3
# Dias entre publicacion e inclusion en KEV

dias = pd.to_numeric(
    df["dias_hasta_kev"],
    errors="coerce"
).dropna()

dias = dias[dias >= 0]

print("\n3. TIEMPO HASTA INCORPORACION A CISA KEV")

if not dias.empty:

    print(f"Promedio: {dias.mean():.2f} dias")
    print(f"Mediana: {dias.median():.2f} dias")
    print(f"Minimo: {dias.min():.0f} dias")
    print(f"Maximo: {dias.max():.0f} dias")

    plt.figure(figsize=(10, 6))

    plt.hist(
        dias,
        bins=10,
        color="#A78BFA",
        edgecolor="#0F172A"
    )

    plt.axvline(
        dias.mean(),
        color="#FBBF24",
        linestyle="--",
        label=f"Promedio: {dias.mean():.1f} dias"
    )

    plt.title("Tiempo entre publicacion e inclusion en KEV")
    plt.xlabel("Cantidad de dias")
    plt.ylabel("Frecuencia")
    plt.legend()
    plt.tight_layout()

    plt.savefig(
        GRAFICOS / "03_tiempo_kev.png",
        dpi=200
    )

    plt.close()

else:
    print("No existen fechas validas para el analisis.")

# PREGUNTA 4
# Uso conocido de ransomware

ransomware = df["ransomware"].value_counts()

conocidos = (
    df["ransomware"] == "CONOCIDO"
).sum()

print("\n4. RANSOMWARE")
print(ransomware.to_string())

print(
    f"Uso conocido en ransomware: "
    f"{conocidos / total * 100:.2f}%"
)

plt.figure(figsize=(9, 6))

ransomware.plot(
    kind="bar",
    color=[
        "#EF4444" if r == "CONOCIDO"
        else "#64748B"
        for r in ransomware.index
    ]
)

plt.title("Uso conocido en campanas de ransomware")
plt.xlabel("Estado de conocimiento")
plt.ylabel("Cantidad de vulnerabilidades")
plt.xticks(rotation=0)
plt.tight_layout()

plt.savefig(
    GRAFICOS / "04_ransomware.png",
    dpi=200
)

plt.close()

# PREGUNTA 5
# Vulnerabilidades prioritarias

prioridades = df["prioridad"].value_counts()

print("\n5. PRIORIDAD DE ATENCION")
print(prioridades.to_string())

orden = {
    "URGENTE": 1,
    "ALTA": 2,
    "REQUIERE EVALUACION": 3,
    "REVISAR": 4
}

df["orden_prioridad"] = (
    df["prioridad"].map(orden).fillna(5)
)

ranking = df.sort_values(
    ["orden_prioridad", "cvss"],
    ascending=[True, False]
)

columnas = [
    "cve_id",
    "fabricante",
    "producto",
    "cvss",
    "severidad",
    "prioridad"
]

print("\n=== RANKING DE VULNERABILIDADES ===")
print(ranking[columnas].to_string(index=False))

ranking[columnas].to_csv(
    RESULTADOS / "ranking_prioridades.csv",
    index=False,
    encoding="utf-8-sig"
)

# Guardar conclusiones automaticas

conclusiones = [
    "CYBERWATCH - RESULTADOS DEL ANALISIS",
    "",
    f"Vulnerabilidades analizadas: {total}",
    "",
    f"Fabricante con mayor frecuencia: "
    f"{fabricantes.index[0]} "
    f"({fabricantes.iloc[0]} registros).",
    "",
    f"El {porcentaje:.2f}% presenta severidad "
    "alta o critica.",
    "",
    f"El {conocidos / total * 100:.2f}% tiene "
    "uso conocido en campanas de ransomware.",
    "",
    "Distribucion de prioridades:",
    prioridades.to_string(),
    "",
    "LIMITACIONES:",
    "Los resultados corresponden a la muestra analizada.",
    "La prioridad es una clasificacion orientativa.",
    "Ransomware desconocido no significa ausencia.",
    "La fecha KEV no representa el primer ataque."
]

if not dias.empty:
    conclusiones.append(
        f"\nTiempo promedio hasta inclusion en KEV: "
        f"{dias.mean():.2f} dias."
    )

(RESULTADOS / "conclusiones.txt").write_text(
    "\n".join(conclusiones),
    encoding="utf-8"
)

print("\n=== GRAFICOS GENERADOS ===")

for archivo in sorted(GRAFICOS.glob("*.png")):
    print(archivo.name)

print("\n" + "=" * 60)
print("ANALISIS FINALIZADO CORRECTAMENTE")
print("=" * 60)
