# Cryptography-AES-256

Aplicación web que cifra y descifra texto con **AES-256 en modo GCM**, construida con Flask (Python) y una interfaz en HTML, CSS y JavaScript. El proyecto tiene dos objetivos: que el cifrado sea **real** (usa una librería criptográfica auditada) y que sirva para **entender** cómo funciona AES por dentro.

---

## Índice

1. [¿Qué es AES?](#1-qué-es-aes)
2. [Cómo funciona AES-256](#2-cómo-funciona-aes-256)
3. [Del bloque al mensaje: el modo GCM](#3-del-bloque-al-mensaje-el-modo-gcm)
4. [De la contraseña a la clave: PBKDF2](#4-de-la-contraseña-a-la-clave-pbkdf2)
5. [Cómo la página muestra todo esto](#5-cómo-la-página-muestra-todo-esto)
6. [Arquitectura del proyecto](#6-arquitectura-del-proyecto)
7. [Instalación y uso](#7-instalación-y-uso)
8. [Seguridad: alcances y limitaciones](#8-seguridad-alcances-y-limitaciones)
9. [Mejoras futuras](#9-mejoras-futuras)
10. [Referencias](#10-referencias)

---

## 1. ¿Qué es AES?

**AES** (*Advanced Encryption Standard*) es un algoritmo de **cifrado simétrico por bloques**:

- **Simétrico**: la misma clave sirve para cifrar y para descifrar.
- **Por bloques**: procesa los datos en bloques fijos de **128 bits (16 bytes)**.

Fue diseñado por los criptógrafos belgas Joan Daemen y Vincent Rijmen con el nombre *Rijndael*, y el NIST (Estados Unidos) lo estandarizó en 2001 como **FIPS 197**, tras un concurso público internacional que duró varios años. Hoy es el estándar de facto para proteger datos en reposo y en tránsito: HTTPS/TLS, Wi-Fi (WPA2/WPA3), discos cifrados, gestores de contraseñas, etc.

### Variantes

El tamaño del bloque es siempre 128 bits; lo que cambia es la longitud de la clave y, con ella, el número de rondas:

| Variante | Clave | Rondas | Claves posibles |
|----------|-------|--------|-----------------|
| AES-128  | 128 bits | 10 | 2¹²⁸ |
| AES-192  | 192 bits | 12 | 2¹⁹² |
| **AES-256** | **256 bits** | **14** | **2²⁵⁶** |

Este proyecto usa **AES-256**.

---

## 2. Cómo funciona AES-256

### 2.1 La matriz de estado

AES organiza cada bloque de 16 bytes en una **matriz de 4×4 bytes** llamada *estado*, rellenándola **por columnas**:

```
Bloque: b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15

        ┌─────┬─────┬─────┬─────┐
        │ b0  │ b4  │ b8  │ b12 │
        ├─────┼─────┼─────┼─────┤
Estado: │ b1  │ b5  │ b9  │ b13 │
        ├─────┼─────┼─────┼─────┤
        │ b2  │ b6  │ b10 │ b14 │
        ├─────┼─────┼─────┼─────┤
        │ b3  │ b7  │ b11 │ b15 │
        └─────┴─────┴─────┴─────┘
```

Todas las operaciones de AES transforman esta matriz.

### 2.2 Estructura general

```
Texto en claro (16 bytes)
        │
        ▼
 AddRoundKey (clave de ronda 0)
        │
        ▼
┌──────────────────────┐
│  Rondas 1 a 13       │   ← se repiten 13 veces
│  1. SubBytes         │
│  2. ShiftRows        │
│  3. MixColumns       │
│  4. AddRoundKey      │
└──────────────────────┘
        │
        ▼
┌──────────────────────┐
│  Ronda final (14)    │   ← sin MixColumns
│  1. SubBytes         │
│  2. ShiftRows        │
│  3. AddRoundKey      │
└──────────────────────┘
        │
        ▼
Texto cifrado (16 bytes)
```

### 2.3 Las cuatro transformaciones

**SubBytes (sustitución).** Cada byte se reemplaza por otro usando una tabla fija de 256 entradas, la **S-Box**. Esta tabla se construye con el inverso multiplicativo de cada byte en el campo finito GF(2⁸), seguido de una transformación afín. Es la única operación **no lineal** de AES, y es lo que impide que el cifrado se reduzca a un sistema de ecuaciones lineales fácil de resolver. Esto es **confusión** en el sentido de Shannon: oculta la relación entre la clave y el texto cifrado.

**ShiftRows (desplazamiento de filas).** Las filas de la matriz se rotan hacia la izquierda: la fila 0 no se mueve, la fila 1 se desplaza 1 posición, la fila 2 se desplaza 2 y la fila 3 se desplaza 3. Así, los bytes de una misma columna terminan repartidos en columnas distintas.

**MixColumns (mezcla de columnas).** Cada columna se trata como un polinomio sobre GF(2⁸) y se multiplica por una matriz fija:

```
┌ 2 3 1 1 ┐   ┌ s0 ┐
│ 1 2 3 1 │ × │ s1 │      (las multiplicaciones y sumas son en GF(2⁸);
│ 1 1 2 3 │   │ s2 │       la suma es un XOR)
└ 3 1 1 2 ┘   └ s3 ┘
```

Junto con ShiftRows, esto produce **difusión**: cambiar un solo bit de entrada altera, tras pocas rondas, aproximadamente la mitad de los bits de salida (*efecto avalancha*).

**AddRoundKey (suma de clave).** Se hace un XOR entre el estado y la **clave de ronda** de 128 bits correspondiente. Es el único paso donde interviene la clave secreta.

### 2.4 Expansión de clave (*Key Schedule*)

La clave de 256 bits no se usa directamente en cada ronda. Un algoritmo llamado **expansión de clave** la convierte en **15 claves de ronda** de 128 bits (240 bytes en total), una para el paso inicial y una por cada una de las 14 rondas. Este proceso emplea rotaciones, la misma S-Box y constantes de ronda para que cada clave de ronda sea distinta y las relaciones entre ellas sean difíciles de explotar.

### 2.5 Descifrado

Cada operación es invertible, así que el descifrado aplica las inversas **en orden contrario**: `InvShiftRows`, `InvSubBytes`, `AddRoundKey` (el XOR es su propio inverso) e `InvMixColumns` (con la matriz de coeficientes 14, 11, 13 y 9), usando las claves de ronda en orden inverso.

### 2.6 ¿Qué tan seguro es AES-256?

- Un ataque de **fuerza bruta** tendría que probar hasta 2²⁵⁶ claves (aproximadamente 10⁷⁷). No es factible con ninguna tecnología clásica conocida.
- Contra computadoras cuánticas, el algoritmo de Grover reduciría la seguridad efectiva de AES-256 a unos 128 bits, lo cual sigue siendo considerado seguro. Por eso AES-256 es la recomendación habitual para protección a largo plazo.
- Los mejores ataques publicados (por ejemplo, los de claves relacionadas) mejoran marginalmente la fuerza bruta o requieren condiciones irreales. **No existe un ataque práctico contra AES completo.**
- Los fallos reales casi siempre vienen de la **implementación** (ataques de canal lateral, reutilización de nonces, malas contraseñas), no del algoritmo. Esto es importante y se retoma en la [sección 8](#8-seguridad-alcances-y-limitaciones).

---

## 3. Del bloque al mensaje: el modo GCM

AES por sí solo solo sabe cifrar **un bloque de 16 bytes**. Para cifrar mensajes de cualquier longitud se necesita un **modo de operación**. Si se cifra cada bloque por separado con la misma clave (modo ECB), los bloques iguales producen texto cifrado igual y se filtran patrones, por lo que **ECB no debe usarse**.

Este proyecto usa **GCM** (*Galois/Counter Mode*), que combina dos ideas:

1. **CTR (contador)**: AES cifra una secuencia de contadores derivados de un *nonce* y el resultado se combina por XOR con el texto. Convierte a AES en un cifrador de flujo, sin necesidad de relleno (*padding*).
2. **GHASH (autenticación)**: calcula una etiqueta de **128 bits** (*tag*) sobre todo el texto cifrado.

El resultado es **cifrado autenticado** (AEAD): además de confidencialidad ofrece **integridad y autenticidad**. Si alguien modifica un solo bit del texto cifrado, o si la contraseña es incorrecta, la verificación de la etiqueta falla y **no se devuelve ningún texto**, en lugar de entregar basura.

**Regla de oro:** el par *(clave, nonce)* **nunca debe repetirse**. En este proyecto cada cifrado genera una sal y un nonce aleatorios nuevos.

---

## 4. De la contraseña a la clave: PBKDF2

AES necesita una clave binaria de 256 bits, pero las personas escriben contraseñas. Usar la contraseña directamente sería inseguro, así que se usa una **función de derivación de claves**:

```
clave (32 bytes) = PBKDF2-HMAC-SHA256(contraseña, sal, iteraciones = 200 000)
```

- La **sal** (16 bytes aleatorios) garantiza que la misma contraseña produzca claves distintas en cada cifrado e impide el uso de tablas precalculadas (*rainbow tables*).
- Las **iteraciones** hacen deliberadamente lento cada intento, lo que encarece los ataques de diccionario y de fuerza bruta contra la contraseña.

La seguridad de todo el sistema termina dependiendo de la **fortaleza de la contraseña**: AES-256 es prácticamente inquebrantable, pero una contraseña débil puede adivinarse sin tocar AES.

### Formato del resultado

Todo lo necesario para descifrar se empaqueta en un único bloque codificado en Base64:

```
┌────────────┬────────────┬────────────┬────────────────────┐
│ sal        │ nonce      │ tag        │ texto cifrado      │
│ 16 bytes   │ 12 bytes   │ 16 bytes   │ longitud variable  │
└────────────┴────────────┴────────────┴────────────────────┘
                     ↓ Base64 ↓
              "MMRm/Fn1t2AH5WoI6vl1..."
```

La sal, el nonce y la etiqueta **no son secretos**; solo la contraseña lo es.

---

## 5. Cómo la página muestra todo esto

La interfaz está pensada para que el flujo de cifrado sea visible y no una "caja negra".

### 5.1 Dos paneles, dos direcciones

- **Panel 01 — Cifrar:** recibe un texto y una contraseña, y devuelve el paquete cifrado en Base64, listo para copiar.
- **Panel 02 — Descifrar:** recibe el paquete cifrado y la contraseña, y recupera el texto original. Si la contraseña es incorrecta o los datos fueron alterados, muestra un error, lo que ilustra en la práctica la **autenticación de GCM**.

### 5.2 La cuadrícula 4×4 del encabezado

La cuadrícula animada en la parte superior representa la **matriz de estado** de la [sección 2.1](#21-la-matriz-de-estado): 16 celdas, una por cada byte de un bloque. Al cifrar o descifrar, las celdas se iluminan en secuencia mostrando valores hexadecimales derivados del texto.

> **Nota académica importante:** esta cuadrícula es una **ilustración**, no una traza real del algoritmo. Los valores que muestra se calculan en JavaScript a partir de los caracteres del texto (módulo 256) y **no** corresponden a los estados intermedios reales de las 14 rondas. Su función es dar una imagen concreta de la estructura de datos que AES manipula. El cifrado real ocurre en el servidor, con la librería `pycryptodome`.

### 5.3 Qué enseña cada elemento

| Elemento de la página | Concepto que ilustra |
|---|---|
| Cuadrícula 4×4 | Matriz de estado y bloques de 16 bytes |
| Resultado en Base64 distinto cada vez, incluso con el mismo texto y contraseña | Sal y nonce aleatorios; la aleatoriedad protege contra patrones |
| Error al usar una contraseña incorrecta | Cifrado autenticado (etiqueta GCM) |
| Etiqueta "AES-256 · GCM" | Tamaño de clave y modo de operación |
| Nota al pie sobre PBKDF2 | Derivación de claves a partir de contraseñas |

**Ejercicio sugerido:** cifra el mismo texto con la misma contraseña dos veces y compara los resultados. Serán completamente distintos, pero ambos descifran correctamente al texto original.

### 5.4 Relación con el script didáctico original

El proyecto partió de un script en Python que implementaba **una sola ronda** de AES a mano (`SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey` y sus inversas), con una clave de ceros y sin expansión de clave. Ese enfoque es excelente para **aprender las transformaciones**, pero no es AES completo ni es seguro. Esta aplicación lo sustituye, para el cifrado real, por una librería auditada. Las dos versiones se complementan: el script explica **cómo** funciona AES; la aplicación muestra **cómo se usa correctamente** en un sistema real.

---

## 6. Arquitectura del proyecto

```
aes-app/
├── app.py               # Backend Flask: rutas /, /encrypt y /decrypt
├── requirements.txt     # Flask y pycryptodome
├── templates/
│   └── index.html       # Estructura de la página
└── static/
    ├── style.css        # Estilos y tema visual
    └── app.js           # Lógica del navegador: peticiones y animación
```

### Flujo de cifrado

```
Navegador                          Servidor (Flask)
─────────                          ────────────────
texto + contraseña ──POST /encrypt──▶  genera sal y nonce aleatorios
                                       deriva la clave (PBKDF2)
                                       cifra con AES-256-GCM
paquete Base64     ◀────JSON─────────  empaqueta sal+nonce+tag+cifrado
```

### Flujo de descifrado

```
paquete + contraseña ──POST /decrypt──▶  separa sal, nonce, tag y cifrado
                                         deriva la clave con la misma sal
                                         descifra y verifica la etiqueta
texto original       ◀────JSON────────   (o error si la verificación falla)
```

### Tecnologías

- **Python 3** y **Flask**: servidor web y rutas.
- **pycryptodome**: AES-GCM, PBKDF2 y generación de bytes aleatorios seguros.
- **HTML, CSS y JavaScript**: interfaz, estilos y comunicación con el servidor mediante `fetch`.

---

## 7. Instalación y uso

Requisitos: **Python 3.9 o superior**.

```bash
# 1. Entrar a la carpeta del proyecto
cd aes-app

# 2. Instalar dependencias
py -m pip install -r requirements.txt      # Windows
# python3 -m pip install -r requirements.txt   # Linux / macOS

# 3. Ejecutar
py app.py                                   # Windows
# python3 app.py                               # Linux / macOS
```

Abre `http://127.0.0.1:5000` en el navegador.

Para detener el servidor, presiona `Ctrl + C` en la terminal. Si cambias archivos y no ves los cambios, verifica que no haya un servidor anterior todavía ocupando el puerto 5000.

---

## 8. Seguridad: alcances y limitaciones

Este proyecto es **educativo y de portafolio**. Es correcto en su criptografía, pero no debe considerarse un producto listo para proteger información crítica sin las mejoras indicadas abajo.

**Lo que hace bien**

- Usa una librería criptográfica auditada en lugar de implementar AES a mano.
- Usa cifrado autenticado (GCM) y detecta alteraciones o contraseñas incorrectas.
- Genera sal y nonce aleatorios nuevos en cada operación.
- No almacena contraseñas, claves ni textos en ningún lado.

**Limitaciones conocidas**

1. **El cifrado ocurre en el servidor.** El texto en claro y la contraseña viajan del navegador al servidor antes de cifrarse. En `127.0.0.1` nunca salen de tu equipo, pero si se despliega en internet **es obligatorio usar HTTPS**, y aun así el servidor llega a ver el texto en claro. Para que el servidor nunca lo vea, el cifrado debería hacerse en el navegador con la **Web Crypto API**.
2. **Iteraciones de PBKDF2.** Se usan 200 000; las guías actuales (por ejemplo, OWASP) recomiendan cifras más altas para PBKDF2-HMAC-SHA256, del orden de 600 000. También conviene valorar alternativas más resistentes al hardware especializado, como**scrypt** o **Argon2**.
3. **Ataques de canal lateral.** Las implementaciones de software de AES pueden filtrar información por tiempos de ejecución o patrones de caché. Las librerías maduras mitigan parte del problema, pero ninguna implementación en software es perfecta frente a un atacante con acceso físico o muy cercano a la máquina.
4. **Modo de desarrollo.** `debug=True` es solo para desarrollo. En producción hay que desactivarlo y usar un servidor WSGI como `gunicorn`.
5. **Sin límite de tamaño de petición.** Textos muy grandes se cargan completos en memoria; convendría configurar `MAX_CONTENT_LENGTH`.
6. **Sin protección contra abuso.** No hay límite de intentos (*rate limiting*) en `/decrypt`.
7. **La contraseña es el eslabón débil.** Ninguna configuración compensa una contraseña corta o predecible.
7. **La contraseña es el eslabón débil.** Ninguna configuración compensa una contraseña corta o predecible.

---
