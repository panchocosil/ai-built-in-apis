# Chrome Built-in AI para seguridad

Fecha de investigación: 2026-05-13

## Lo que sí está listo

- `Translator` y `LanguageDetector`: disponibles en Chrome 138 stable.
- `Summarizer`: disponible en Chrome 138 stable.
- `Prompt API`: disponible en Chrome Extensions desde Chrome 138 stable. En web, la documentación de Chrome ya la sitúa en Chrome 148.
- `Structured output` para `Prompt API`: disponible desde Chrome 137.

## Lo que sigue más experimental

- `Writer` y `Rewriter`: developer trial / origin trial.
- `Proofreader`: origin trial.

## Restricciones importantes

- Las APIs con Gemini Nano funcionan en escritorio, no en móvil.
- Requisitos de hardware relevantes: 22 GB libres, GPU con más de 4 GB VRAM o CPU con 16 GB RAM y 4 cores.
- La descarga inicial del modelo ocurre al primer `create()`.
- Se requiere `user activation` para crear sesiones.
- Estas APIs no están disponibles en Web Workers por ahora.
- Para `Prompt API`, conviene inicializar una sesión base y clonar para tareas repetitivas.
- Toda salida del modelo debe tratarse como no confiable al renderizarse.

## Mejor oportunidad para seguridad

La combinación más prometedora hoy es:

1. Chrome Extension
2. `Prompt API` con salida estructurada JSON
3. `Summarizer` como apoyo para triage
4. `LanguageDetector` + `Translator` para reportes multilenguaje

## Ideas reutilizables desde CodeReviewJS

Repositorio revisado:

- [CodeReviewJS](https://github.com/panchocosil/CodeReviewJS)

Hallazgos clave:

- su pieza más útil es `LinkfinderJS.html`
- hace una extracción amplia de rutas y URLs con regex sobre JavaScript
- incorpora un paso manual de `beautify` con `js_beautify` para volver más legible código minificado u ofuscado
- después ordena y elimina duplicados

Patrón principal detectado en el proyecto:

- busca strings entre comillas que parezcan:
  - URLs completas
  - rutas absolutas como `/api/x`
  - rutas relativas como `../x` o `./x`
  - paths con extensiones comunes como `php`, `asp`, `aspx`, `jsp`, `json`, `html`, `js`, `xml`
  - rutas con `?query` o `#fragment`

Por qué sirve:

- es muy rápido
- funciona bien sobre bundles grandes
- rescata endpoints incluso cuando no tenemos AST limpio
- el paso de beautify ayuda bastante en código minificado

Sus límites:

- extrae strings candidatas, no requests reales
- no liga bien `método + URL + headers + body`
- puede producir ruido
- se pierde endpoints construidos dinámicamente en varios pasos
- no entiende semántica de `fetch`, `axios` o wrappers internos

Conclusión práctica:

- conviene usar CodeReviewJS como fase 0 de harvesting
- no conviene usarlo como detector final
- su salida debe alimentar una fase estructurada posterior

## Proyectos candidatos

### 1. Extensión de triage de vulnerabilidades en frontend

Una extensión que inspeccione:

- CSP
- uso de `innerHTML`, `outerHTML`, `insertAdjacentHTML`
- listeners `message`
- formularios inseguros
- cookies accesibles por JS
- patrones de `localStorage` / `sessionStorage`
- scripts inline
- patrones que debilitan defensas contra XSS o facilitan bypasses

Luego envía el contexto al `Prompt API` y devuelve JSON con:

- tipo de hallazgo
- CWE probable
- severidad
- confianza
- evidencia
- recomendación

Por qué conviene:

- usa el entorno donde el `Prompt API` está más maduro
- mantiene el análisis local
- permite iterar rápido con páginas reales

Además, esta misma extensión puede incorporar dos módulos muy valiosos:

- análisis estático de JavaScript cargado en la página
- reconstrucción de requests observados o inferidos a formato `curl`

#### 1.a Análisis de código JavaScript

Capacidades:

- localizar llamadas a `fetch`, `XMLHttpRequest`, `axios`, `navigator.sendBeacon`
- detectar construcción dinámica de URLs
- identificar uso de tokens, cookies, API keys expuestas y cabeceras de autenticación
- detectar sinks peligrosos y flujo aproximado hacia ellos
- detectar defensas XSS frágiles o inconsistentes
- marcar patrones de riesgo como:
  - `eval`, `new Function`
  - `innerHTML` con datos variables
  - `postMessage('*')`
  - deserialización insegura
  - uso inseguro de `localStorage` para secretos

Salida esperada:

- archivo o script origen
- línea o bloque relevante
- tipo de hallazgo
- evidencia
- nivel de confianza

Chequeos específicos para XSS y bypasses:

- distinguir contexto de inyección:
  - HTML
  - atributo HTML
  - URL
  - JavaScript inline
  - CSS
- detectar mezcla incorrecta de encoding y contexto
- detectar uso de sanitizadores inseguros o configuraciones débiles
- detectar confianza excesiva en blacklist de caracteres o regex débiles
- detectar uso peligroso de:
  - `dangerouslySetInnerHTML`
  - `v-html`
  - `innerHTML`
  - `srcdoc`
  - `document.write`
  - `Range.createContextualFragment`
  - `setAttribute` sobre atributos ejecutables o sensibles
- detectar flujos desde fuentes controlables:
  - `location`
  - `document.URL`
  - `document.referrer`
  - `postMessage`
  - `localStorage`
  - `sessionStorage`
  - `window.name`
- revisar si CSP deja margen innecesario, por ejemplo:
  - `unsafe-inline`
  - `unsafe-eval`
  - nonces o hashes ausentes donde corresponda
  - directivas demasiado amplias
- señalar lugares donde una sanitización parcial podría permitir variantes de bypass

Salida esperada para XSS:

- sink afectado
- source probable
- contexto de ejecución
- defensa presente
- debilidad observada
- severidad
- recomendación de corrección

Pipeline recomendado para endpoints:

1. `beautify` opcional del bundle o script
2. harvesting por regex estilo CodeReviewJS
3. parseo estructurado para detectar:
   - `fetch(...)`
   - `axios.get/post/request(...)`
   - `XMLHttpRequest.open(...)`
   - wrappers internos tipo `request("POST", "/api/x", body)`
4. resolución parcial de concatenaciones simples
5. normalización y deduplicado
6. enriquecimiento con el modelo para explicar el endpoint y priorizar riesgos

#### 1.b Extractor de endpoints a `curl`

La idea no es solo listar endpoints, sino reconstruir llamadas útiles para repro y testing.

Datos a extraer:

- método HTTP
- URL completa
- query params
- headers observables
- tipo de contenido
- body JSON, form-data o urlencoded
- credenciales inferidas: bearer, cookies, custom auth headers
- indicios de CSRF tokens o nonces

Salida esperada:

- endpoint normalizado
- explicación breve de para qué parece servir
- `curl` reproducible
- notas sobre campos faltantes o dinámicos

Ejemplo de salida:

```bash
curl 'https://target.tld/api/v1/profile?id=42' \
  -X POST \
  -H 'content-type: application/json' \
  -H 'authorization: Bearer <TOKEN>' \
  -H 'x-csrf-token: <CSRF>' \
  --data-raw '{"name":"test","role":"user"}'
```

#### Cómo obtener esos `curl`

Hay dos fuentes complementarias:

1. Desde código JS

- inspeccionar `fetch`, `axios`, `XHR`
- usar regex estilo CodeReviewJS para descubrir rutas candidatas aunque no sepamos todavía el método
- reconstruir requests estáticos o semi-estáticos
- marcar placeholders cuando haya valores dinámicos no resolubles

2. Desde tráfico real de la pestaña

- observar requests de la página desde la extensión
- capturar método, URL, headers y payload reales
- generar `curl` mucho más fiel para pruebas manuales

La segunda opción es la más potente para seguridad.

### 2. Revisor local de snippets y diffs

Una app pequeña donde pegas:

- un archivo JS/TS/HTML
- un diff
- un bloque de configuración

Y el `Prompt API` devuelve objetos estructurados con hallazgos.

Por qué conviene:

- MVP más simple
- ideal para calibrar prompts y esquema JSON
- fácil de evaluar contra un set de casos conocidos

### 3. Resumidor de reportes de seguridad

Usar `Summarizer` para resumir:

- salidas de Semgrep
- logs de escáneres
- findings largos de pentest
- issues duplicados

Salida esperada:

- resumen ejecutivo
- top riesgos
- acciones recomendadas

### 4. Normalizador multilenguaje de reportes bug bounty

Pipeline:

1. `LanguageDetector`
2. `Translator`
3. `Prompt API`

Para extraer:

- activo afectado
- pasos de reproducción
- impacto
- evidencia faltante

### 5. Asistente de remediación

Tomar un hallazgo estructurado y generar:

- parche sugerido
- explicación corta
- checklist de validación

Este proyecto depende más de `Writer` / `Rewriter`, así que no lo pondría primero.

## Recomendación

Empezar por el proyecto 1 con un alcance muy reducido:

- inspección de DOM y patrones XSS
- análisis de CSP
- extracción básica de llamadas `fetch` y `axios`
- harvesting inicial de rutas con regex inspiradas en CodeReviewJS
- clasificación estructurada con `Prompt API`
- resumen corto con `Summarizer`

## Plan de ejecución

### Fase 1: laboratorio mínimo

- Crear extensión MV3
- Agregar panel o popup simple
- Detectar disponibilidad de `LanguageModel`
- Implementar descarga y progreso del modelo
- Definir JSON Schema para hallazgos

### Fase 2: primer detector útil

- Extraer señales locales del DOM y de scripts inline
- Identificar sinks peligrosos
- Añadir paso de `beautify` para JS minificado
- Añadir extractor regex estilo CodeReviewJS para rutas candidatas
- Parsear JavaScript para encontrar endpoints y requests
- Enviar contexto acotado al modelo
- Mostrar findings con confianza y evidencia
- Generar `curl` con placeholders cuando falten valores dinámicos

### Fase 3: evaluación

- Armar dataset con casos vulnerables y benignos
- Medir precisión, recall práctico y tasa de ruido
- Ajustar prompts, contexto y esquema

### Fase 4: ampliación

- Soporte para `postMessage`, CORS visible, storage y formularios
- Captura de tráfico real para generar `curl` exactos
- Traducción de hallazgos
- Exportación de reportes

## Qué no haría primero

- un agente autónomo “encuentra todo”
- depender de `Writer`, `Rewriter` o `Proofreader` para el MVP
- análisis pesado en páginas completas sin reducción previa de contexto
- confiar solo en regex para extraer endpoints completos
- generar payloads de bypass automáticamente
- renderizar HTML del modelo sin sanitización estricta

## Siguiente paso recomendado

Construir un MVP de extensión con este alcance:

- entrada: pestaña actual
- extracción: DOM + CSP + sinks XSS básicos + `fetch`/`axios`
- IA: `Prompt API` con `responseConstraint`
- salida: lista de hallazgos con `severity`, `confidence`, `cwe`, `evidence`, `fix`
- extra: tabla de endpoints detectados y su equivalente en `curl`
