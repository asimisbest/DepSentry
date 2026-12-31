"""Typosquatting detection against popular npm and PyPI packages."""

from __future__ import annotations

import re

from depsentry.models import Finding
from depsentry.rules import make_finding

POPULAR_NPM: set[str] = {
    "lodash", "chalk", "request", "commander", "react", "react-dom", "express",
    "debug", "async", "fs-extra", "moment", "prop-types", "tslib", "axios",
    "bluebird", "underscore", "vue", "webpack", "uuid", "mkdirp", "glob",
    "yargs", "colors", "inquirer", "minimist", "body-parser", "rxjs", "babel-core",
    "dotenv", "semver", "rimraf", "classnames", "cheerio", "eslint", "typescript",
    "jest", "mocha", "prettier", "next", "nuxt", "vite", "esbuild", "rollup",
    "tailwindcss", "postcss", "autoprefixer", "socket.io", "ws", "jsonwebtoken",
    "bcrypt", "bcryptjs", "mongoose", "sequelize", "prisma", "pg", "mysql2",
    "redis", "ioredis", "cors", "helmet", "morgan", "multer", "nodemailer",
    "passport", "zod", "yup", "joi", "ajv", "dayjs", "date-fns", "luxon",
    "ramda", "immer", "zustand", "redux", "mobx", "graphql", "apollo-server",
    "koa", "fastify", "hapi", "nest", "supertest", "cypress", "playwright",
    "puppeteer", "selenium-webdriver", "ora", "boxen", "figlet",
    "execa", "cross-env", "concurrently", "nodemon", "pm2", "winston", "pino",
    "bunyan", "chokidar", "tar", "adm-zip", "archiver", "unzipper", "sharp",
    "jimp", "canvas", "pdfkit", "xlsx", "csv-parser", "papaparse", "xml2js",
    "js-yaml", "toml", "ini", "marked", "markdown-it", "highlight.js", "prismjs",
    "three", "d3", "chart.js", "echarts", "leaflet", "stripe", "twilio",
    "aws-sdk", "firebase", "supabase", "openai", "langchain", "ethers", "web3",
    "got", "node-fetch", "undici", "superagent", "form-data", "qs", "url-parse",
    "nanoid", "shortid", "crypto-js", "node-forge", "jose", "tweetnacl",
    "lru-cache", "p-limit", "p-queue", "retry", "bottleneck", "cron", "node-cron",
}

POPULAR_PYPI: set[str] = {
    "requests", "urllib3", "boto3", "botocore", "setuptools", "wheel", "pip",
    "numpy", "pandas", "scipy", "matplotlib", "scikit-learn", "torch", "tensorflow",
    "keras", "transformers", "pillow", "opencv-python", "flask", "django", "fastapi",
    "uvicorn", "gunicorn", "starlette", "pydantic", "sqlalchemy", "alembic",
    "psycopg2", "pymysql", "pymongo", "redis", "celery", "aiohttp", "httpx",
    "beautifulsoup4", "lxml", "scrapy", "selenium", "playwright", "pytest",
    "coverage", "tox", "black", "ruff", "flake8", "mypy", "pylint", "isort",
    "click", "typer", "rich", "tqdm", "colorama", "pyyaml", "toml", "tomli",
    "python-dotenv", "jinja2", "markupsafe", "cryptography", "pyjwt", "passlib",
    "bcrypt", "paramiko", "fabric", "ansible", "docker", "kubernetes", "awscli",
    "google-cloud-storage", "azure-storage-blob", "openai", "anthropic", "langchain",
    "grpcio", "protobuf", "pyarrow", "polars", "duckdb", "dask", "ray", "streamlit",
    "gradio", "jupyter", "ipython", "notebook", "seaborn", "plotly", "bokeh",
    "nltk", "spacy", "gensim", "xgboost", "lightgbm", "catboost", "sympy",
    "networkx", "shapely", "geopandas", "faker", "factory-boy", "hypothesis",
    "dateutil", "python-dateutil", "pytz", "arrow", "pendulum", "packaging",
    "certifi", "charset-normalizer", "idna", "six", "attrs", "cattrs", "marshmallow",
    "jsonschema", "pyopenssl", "cffi", "cython", "psutil", "watchdog", "schedule",
    "apscheduler", "loguru", "structlog", "sentry-sdk", "prometheus-client",
    "stripe", "twilio", "sendgrid", "discord.py", "python-telegram-bot", "tweepy",
}

_DECORATOR_PREFIXES = ("python-", "py-", "py", "node-", "js-", "npm-")
_DECORATOR_SUFFIXES = ("-py", "-python", "-js", "-node", "-npm", "-pkg", "-lib", "-official", "js", "py")


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (insert, delete, substitute, adjacent swap)."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def _normalize(name: str) -> str:
    if name.startswith("@") and "/" in name:
        name = name.split("/", 1)[1]
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def check_typosquat(
    package_name: str,
    ecosystem: str,
    manifest_file: str = "package.json",
) -> Finding | None:
    if not package_name:
        return None

    raw = package_name.strip().lower()
    if raw.startswith("@") and "/" in raw:
        raw = raw.split("/", 1)[1]
    norm = _normalize(raw)

    if ecosystem == "npm":
        catalog = POPULAR_NPM
    elif ecosystem == "pypi":
        catalog = POPULAR_PYPI
    else:
        catalog = POPULAR_NPM | POPULAR_PYPI

    norm_catalog = {_normalize(p): p for p in catalog}

    if norm in norm_catalog:
        return None

    for pre in _DECORATOR_PREFIXES:
        if raw.startswith(pre):
            stripped = _normalize(raw[len(pre):])
            if stripped in norm_catalog and len(stripped) >= 4:
                target = norm_catalog[stripped]
                return make_finding(
                    "DS-021",
                    manifest_file,
                    1,
                    f"Package '{package_name}' looks like a combosquat of popular {ecosystem} package '{target}' (added prefix '{pre}').",
                    evidence=f"combosquat match: {package_name} -> {target}",
                )
    for suf in _DECORATOR_SUFFIXES:
        if raw.endswith(suf):
            stripped = _normalize(raw[:-len(suf)])
            if stripped in norm_catalog and len(stripped) >= 4:
                target = norm_catalog[stripped]
                return make_finding(
                    "DS-021",
                    manifest_file,
                    1,
                    f"Package '{package_name}' looks like a combosquat of popular {ecosystem} package '{target}' (added suffix '{suf}').",
                    evidence=f"combosquat match: {package_name} -> {target}",
                )

    best_match: tuple[int, str] | None = None
    for cat_norm, original in norm_catalog.items():
        if abs(len(norm) - len(cat_norm)) > 2:
            continue
        if len(cat_norm) < 4:
            continue
        dist = damerau_levenshtein(norm, cat_norm)
        max_dist = 1 if len(cat_norm) < 7 else 2
        if 0 < dist <= max_dist:
            if best_match is None or dist < best_match[0]:
                best_match = (dist, original)

    if best_match:
        dist, target = best_match
        return make_finding(
            "DS-021",
            manifest_file,
            1,
            f"Package '{package_name}' is edit distance {dist} from popular {ecosystem} package '{target}'.",
            evidence=f"damerau-levenshtein({package_name}, {target}) = {dist}",
        )

    return None
