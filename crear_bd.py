
import sqlite3
import pandas as pd
from pathlib import Path

BASE = Path(__file__).resolve().parent
CSV = BASE / "data" / "cisa_kev.csv"
BD = BASE / "data" / "cyberwatch.db"

print("=" * 55)
print("CYBERWATCH - VULNERABILITY INTELLIGENCE")
print("CREACION DE BASE DE DATOS")
print("=" * 55)

# Leer archivo CSV
df = pd.read_csv(CSV, encoding="utf-8-sig")

print(f"\nRegistros originales: {len(df)}")

# Limpiar datos
df = df.dropna(subset=["cveID", "vendorProject", "product"])
df = df.drop_duplicates(subset=["cveID"])

print(f"Registros validos: {len(df)}")

# Conectar con SQLite
conn = sqlite3.connect(BD)
conn.execute("PRAGMA foreign_keys = ON")
cursor = conn.cursor()

# Crear tablas
cursor.executescript("""
CREATE TABLE IF NOT EXISTS fabricantes (
    id_fabricante INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS productos (
    id_producto INTEGER PRIMARY KEY AUTOINCREMENT,
    id_fabricante INTEGER NOT NULL,
    nombre TEXT NOT NULL,
    UNIQUE(id_fabricante, nombre),
    FOREIGN KEY(id_fabricante)
        REFERENCES fabricantes(id_fabricante)
);

CREATE TABLE IF NOT EXISTS vulnerabilidades (
    cve_id TEXT PRIMARY KEY,
    id_producto INTEGER NOT NULL,
    nombre TEXT,
    fecha_agregado TEXT,
    descripcion TEXT,
    accion_requerida TEXT,
    fecha_limite TEXT,
    ransomware TEXT,
    FOREIGN KEY(id_producto)
        REFERENCES productos(id_producto)
);
""")

# Insertar registros
for _, fila in df.iterrows():

    fabricante = str(fila["vendorProject"]).strip()
    producto = str(fila["product"]).strip()

    cursor.execute("""
        INSERT OR IGNORE INTO fabricantes (nombre)
        VALUES (?)
    """, (fabricante,))

    cursor.execute("""
        SELECT id_fabricante
        FROM fabricantes
        WHERE nombre = ?
    """, (fabricante,))

    id_fabricante = cursor.fetchone()[0]

    cursor.execute("""
        INSERT OR IGNORE INTO productos
        (id_fabricante, nombre)
        VALUES (?, ?)
    """, (id_fabricante, producto))

    cursor.execute("""
        SELECT id_producto
        FROM productos
        WHERE id_fabricante = ? AND nombre = ?
    """, (id_fabricante, producto))

    id_producto = cursor.fetchone()[0]

    cursor.execute("""
        INSERT INTO vulnerabilidades (
            cve_id,
            id_producto,
            nombre,
            fecha_agregado,
            descripcion,
            accion_requerida,
            fecha_limite,
            ransomware
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
            id_producto = excluded.id_producto,
            nombre = excluded.nombre,
            fecha_agregado = excluded.fecha_agregado,
            descripcion = excluded.descripcion,
            accion_requerida = excluded.accion_requerida,
            fecha_limite = excluded.fecha_limite,
            ransomware = excluded.ransomware
    """, (
        fila["cveID"],
        id_producto,
        fila["vulnerabilityName"],
        fila["dateAdded"],
        fila["shortDescription"],
        fila["requiredAction"],
        fila["dueDate"],
        fila["knownRansomwareCampaignUse"]
    ))

conn.commit()

# Mostrar cantidad de registros
print("\n=== RESUMEN DE BASE DE DATOS ===")

for tabla in [
    "fabricantes",
    "productos",
    "vulnerabilidades"
]:
    cantidad = cursor.execute(
        f"SELECT COUNT(*) FROM {tabla}"
    ).fetchone()[0]

    print(f"{tabla.capitalize()}: {cantidad}")

# Consulta JOIN
consulta_join = """
SELECT
    v.cve_id,
    f.nombre AS fabricante,
    p.nombre AS producto,
    v.fecha_agregado,
    v.ransomware
FROM vulnerabilidades v
JOIN productos p
    ON v.id_producto = p.id_producto
JOIN fabricantes f
    ON p.id_fabricante = f.id_fabricante
ORDER BY v.fecha_agregado DESC
"""

datos = pd.read_sql_query(consulta_join, conn)

print("\n=== CONSULTA JOIN ===")
print(datos.head(10).to_string(index=False))

# Consulta GROUP BY
consulta_group = """
SELECT
    f.nombre AS fabricante,
    COUNT(v.cve_id) AS total_vulnerabilidades
FROM vulnerabilidades v
JOIN productos p
    ON v.id_producto = p.id_producto
JOIN fabricantes f
    ON p.id_fabricante = f.id_fabricante
GROUP BY f.id_fabricante, f.nombre
ORDER BY total_vulnerabilidades DESC
LIMIT 10
"""

ranking = pd.read_sql_query(consulta_group, conn)

print("\n=== TOP 10 FABRICANTES ===")
print(ranking.to_string(index=False))

conn.close()

print("\nBase de datos creada correctamente.")
print(f"Ubicacion: {BD}")
