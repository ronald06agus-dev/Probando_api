from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from dotenv import load_dotenv
from datetime import datetime, timedelta
import pymysql
import jwt
import os

load_dotenv()

app = FastAPI(title="API Estadística Aplicada")

CLAVE = os.getenv("CLAVE_SECRETA")

# =====================================
# CONEXIÓN A LA BASE DE DATOS
# =====================================
def conectar():
    return pymysql.connect(
        host=os.getenv("DB_HOST"),
        port=int(os.getenv("DB_PORT", 3306)),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME"),
        cursorclass=pymysql.cursors.DictCursor
    )


# =====================================
# CONFIGURAR SEGURIDAD
# =====================================
security = HTTPBearer()


# =====================================
# MODELO DE LOGIN
# =====================================
class Login(BaseModel):
    email: str
    psw: str


# =====================================
# 1. INICIAR SESIÓN
# =====================================
@app.post("/login")
def login(datos: Login):
    conexion = conectar()

    try:
        with conexion.cursor() as cursor:
            sql = """
                SELECT id, email, Apellidos, Nombres
                FROM usuario
                WHERE email = %s
                AND psw = SHA2(%s, 256)
            """

            cursor.execute(sql, (datos.email, datos.psw))
            usuario = cursor.fetchone()

        if not usuario:
            raise HTTPException(
                status_code=401,
                detail="Correo o contraseña incorrectos"
            )

        token = jwt.encode(
            {
                "id": usuario["id"],
                "exp": datetime.utcnow() + timedelta(hours=2)
            },
            CLAVE,
            algorithm="HS256"
        )

        return {
            "access_token": token,
            "token_type": "bearer"
        }

    finally:
        conexion.close()


# =====================================
# 2. VERIFICAR TOKEN
# =====================================
def verificar_token(
    credenciales: HTTPAuthorizationCredentials = Depends(security)
):
    try:
        token = credenciales.credentials

        datos = jwt.decode(
            token,
            CLAVE,
            algorithms=["HS256"]
        )

        return datos["id"]

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Token expirado"
        )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Token inválido"
        )


# =====================================
# 3. CONSULTAR DATOS DEL USUARIO
# =====================================
@app.get("/mi-usuario")
def mi_usuario(id_usuario: int = Depends(verificar_token)):
    conexion = conectar()

    try:
        with conexion.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, email, Apellidos, Nombres
                FROM usuario
                WHERE id = %s
                """,
                (id_usuario,)
            )

            usuario = cursor.fetchone()

        if not usuario:
            raise HTTPException(
                status_code=404,
                detail="Usuario no encontrado"
            )

        return usuario

    finally:
        conexion.close()


# =====================================
# 4. CONSULTAR PROMEDIO
# =====================================
@app.get("/mi-promedio")
def mi_promedio(id_usuario: int = Depends(verificar_token)):
    conexion = conectar()

    try:
        with conexion.cursor() as cursor:
            cursor.execute(
                """
                SELECT ROUND((nota1 + nota2) / 2, 2) AS promedio
                FROM resultados
                WHERE usuario_id = %s
                """,
                (id_usuario,)
            )

            resultado = cursor.fetchone()

        if not resultado:
            raise HTTPException(
                status_code=404,
                detail="No se encontraron resultados"
            )

        return resultado

    finally:
        conexion.close()


# =====================================
# 5. CONSULTAR NOTAS
# =====================================
@app.get("/mis-notas")
def mis_notas(id_usuario: int = Depends(verificar_token)):
    conexion = conectar()

    try:
        with conexion.cursor() as cursor:
            cursor.execute(
                """
                SELECT U_I, U_II, nivel, obsv, percentil
                FROM resultados
                WHERE usuario_id = %s
                """,
                (id_usuario,)
            )

            resultado = cursor.fetchone()

        if not resultado:
            raise HTTPException(
                status_code=404,
                detail="No se encontraron notas"
            )

        return resultado

    finally:
        conexion.close()


# =====================================
# 6. ENDPOINT DESARROLLADO POR
# =====================================
@app.get("/desarrollado")
def desarrollado():
    return {
        "autor": "Desarrollado por Ronaldiño Augusto Quispe Soncco"
    }