#!/usr/bin/env python3
"""zai_limits — мониторинг квоты GLM Coding Plan (Z.AI). Только stdlib.

Пакет дёргает недокументированные, но рабочие endpoint'ы мониторинга Z.AI.
Endpoint'ы найдены реверс-инжинирингом из community-плагина opencode-glm-quota
(guyinwonder168, MIT) — https://github.com/guyinwonder168/opencode-glm-quota ;
благодарность автору за разведку контракта. Этот пакет — независимый
Python-порт под тем же лицензионным духом (MIT).

Ключ API — по приоритету: --key, ./.env (ZAI_API_KEY/ZHIPU_API_KEY),
opencode auth.json, системный env (ZAI_API_KEY для платформы zai,
ZHIPU_API_KEY для zhipu).

Запуск (после pip install):
    zai-limits                     # квота (лимиты + сброс)
    zai-limits --json              # сырой JSON ответа
    zai-limits --models            # + расход по моделям
    zai-limits --key sk-...        # свой ключ вместо auth.json
    ZAI_API_KEY=sk-... zai-limits
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request

# Платформа: ZAI (api.z.ai, глобальная) или ZHIPU (open.bigmodel.cn, CN).
PLATFORMS = {
    "zai": {
        "name": "Z.AI (api.z.ai)",
        "profile": "https://api.z.ai/api/biz/customer/getCustomerInfo",
        "quota": "https://api.z.ai/api/monitor/usage/quota/limit",
        "models": "https://api.z.ai/api/monitor/usage/model-usage",
        "tools": "https://api.z.ai/api/monitor/usage/tool-usage",
    },
    "zhipu": {
        "name": "Zhipu (open.bigmodel.cn)",
        "quota": "https://open.bigmodel.cn/api/monitor/usage/quota/limit",
        "models": "https://open.bigmodel.cn/api/monitor/usage/model-usage",
        "tools": "https://open.bigmodel.cn/api/monitor/usage/tool-usage",
    },
}

DEFAULT_PLATFORM = "zai"
DEFAULT_AUTH_PATH = Path.home() / ".local" / "share" / "opencode" / "auth.json"
DEFAULT_DOTENV_PATH = Path(".env")
# Пиковое окно Z.AI: 14:00-18:00 по времени штаб-квартиры (UTC+8).
# В МСК (UTC+3) это 09:00-13:00.
PEAK_UTC_OFFSET = 8
PEAK_HOURS_UTC = (14, 18)  # 14:00-18:00 UTC+8

# Расшифровка полей limit.unit/number — Z.AI публично их НЕ документирует.
# Значения ниже — фактические константы из community-плагина opencode-glm-quota
# (src/utils/token-limits.ts), который парсит эти поля для своих подписей.
# Для TOKENS_LIMIT: (unit=3, number=5) → 5-часовое окно, (unit=6, number=1) →
# недельное. Для TIME_LIMIT явной подписи у автора нет; по nextResetTime это
# недельное окно MCP-инструментов. Любая другая комбинация — выводится как
# сырые коды (см. issue #163, «уточнить семантику unit/number»).
TOKENS_LIMIT_5H = (3, 5)     # 5-часовое окно модельных токенов
TOKENS_LIMIT_WEEKLY = (6, 1)  # недельный потолок модельных токенов
# TIME_LIMIT у автора не размечен; по наблюдаемому nextResetTime (~7 дней) это
# недельное окно. unit/number оставляем сырыми — нет подтверждённой расшифровки.

# Платформа → provider-записи в opencode auth.json и env-переменная резерва.
# cycle-2/cycle-3 codex: ключ выбирается СТРОГО по platform, чтобы credential
# одной платформы никогда не уходил на origin другой. Кандидаты — только явные
# Coding-Plan провайдеры; generic OAuth-провайдеры (openai/glm, поле access) НЕ
# кандидаты — это отдельная credential, её отправлять в Authorization нельзя.
# Env-резерв тоже platform-aware: ZAI_API_KEY для zai, ZHIPU_API_KEY для zhipu.
PLATFORM_PROVIDERS = {
    "zai": {"providers": ("zai-coding-plan", "zai"),
            "env": "ZAI_API_KEY"},                     # api.z.ai
    "zhipu": {"providers": ("zhipu-coding-plan", "zhipu"),
              "env": "ZHIPU_API_KEY"},                 # open.bigmodel.cn
}


class _NoAuthRedirectHandler(HTTPRedirectHandler):
    """Редирект-обработчик, НЕ форвардящий Authorization при смене origin.

    cycle-1 codex (critical): дефолтный urllib копирует Authorization на
    редирект даже при смене host/понижении HTTPS→HTTP. Для reverse-engineered
    endpoint'ов без стабильного контракта это утечка ключа Coding Plan на чужой
    хост. Здесь — снимаем Authorization (и Cookie/Proxy-Authorization) перед
    любым редиректом: fail-closed (лучше потерять auth на легитимном same-origin
    редиректе, чем утекать ключом; эти endpoint'ы на редиректах не рассчитаны).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)
        if isinstance(new, Request):
            for name in ("Authorization", "Cookie", "Proxy-authorization"):
                new.remove_header(name)
        return new


# Один opener на процесс — потоков нет, переиспользуем безопасно.
_SAFE_OPENER = urllib.request.build_opener(_NoAuthRedirectHandler)


def _read_dotenv_key(dotenv_path: Path, var_name: str) -> str | None:
    """Читает VAR=value из .env-файла (простой формат: KEY=value построчно).

    Не трогает os.environ — это отдельный источник, читаемый только из файла.
    Нужен, чтобы отвязать ключ zai-limits от системной env-переменной с тем же
    именем, которая может использоваться другими инструментами (например,
    moonbridge/Codex) и обновляться независимо.
    """
    if not dotenv_path.exists():
        return None
    for line in dotenv_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        if key.strip() == var_name:
            value = value.strip().strip('"').strip("'")
            return value or None
    return None


def resolve_api_key(*, auth_path: Path, api_key: str | None,
                    platform: str = DEFAULT_PLATFORM,
                    dotenv_path: Path = DEFAULT_DOTENV_PATH) -> str:
    """Ключ API: --api-key → ./.env → opencode auth.json → системный env.

    auth.json устроен как {<provider>: {type, key/access}}. Provider и env-резерв
    выбираются СТРОГО по platform (cycle-2/3 codex): иначе credential одной
    платформы уходит на origin другой. Generic OAuth-провайдеры (openai/glm,
    поле access) НЕ кандидаты — их token нельзя отправлять в Authorization.

    ./.env стоит ВЫШЕ auth.json и системного os.environ: так ключ zai-limits
    можно закрепить независимо от системной ZAI_API_KEY (та может принадлежать
    другому инструменту и обновляться по другому расписанию) и от auth.json
    (актуализируется внешним логином opencode).
    """
    if api_key:
        return api_key
    spec = PLATFORM_PROVIDERS.get(platform)
    if spec is None:
        raise SystemExit(f"Неизвестная платформа '{platform}'.")
    env_var = spec["env"]

    dotenv_key = _read_dotenv_key(dotenv_path, env_var)
    if dotenv_key:
        return dotenv_key

    if auth_path.exists():
        try:
            auth = json.loads(auth_path.read_text())
        except json.JSONDecodeError as exc:
            raise SystemExit(
                f"{auth_path} повреждён (не JSON): {exc.msg}. "
                f"Используйте --key, {dotenv_path} или {env_var}.") from exc
        providers = spec["providers"]
        for provider in providers:
            entry = auth.get(provider)
            # Только поле 'key' (API-credential Coding Plan). Поле 'access' —
            # это OAuth-токен generic-провайдера, его нельзя отправлять как
            # Coding Plan ключ (cycle-3 codex C3).
            if isinstance(entry, dict):
                value = entry.get("key")
                if isinstance(value, str) and value:
                    return value

    env_key = os.environ.get(env_var)
    if env_key:
        return env_key

    raise SystemExit(
        f"Не найден ключ API. Задайте --key, {env_var} в {dotenv_path}, "
        f"положите ключ в {auth_path} (opencode auth) или задайте системный "
        f"env {env_var}."
    )


def fetch_json(url: str, api_key: str, *, timeout: float = 15.0) -> dict | None:
    """GET с auth. Z.AI принимает голый ключ в Authorization (без Bearer).

    Возвращает None, если ответ пустой (некоторые endpoint'ы — model-usage /
    tool-usage — отдают HTTP 200 с пустым телом, когда нет данных в окне или
    требуются query-параметры; см. issue #163). None обрабатывается вызывающим.
    """
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": api_key,
            "Content-Type": "application/json",
        },
    )
    try:
        with _SAFE_OPENER.open(req, timeout=timeout) as resp:
            body = resp.read().decode()
    except urllib.error.HTTPError as exc:
        body = exc.read().decode()[:300]
        raise SystemExit(f"HTTP {exc.code} от {url}:\n{body}") from exc
    except urllib.error.URLError as exc:
        raise SystemExit(f"сетевая ошибка: {exc.reason}") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise SystemExit(f"сетевая ошибка: {type(exc).__name__}") from exc
    if not body.strip():
        return None
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ответ {url} — не JSON: {exc.msg}") from exc


def account_email(url: str, api_key: str) -> str | None:
    """Only expose the email from a successful profile lookup."""
    try:
        profile = fetch_json(url, api_key, timeout=5.0)
    except (SystemExit, OSError, ValueError, http.client.HTTPException):
        # fetch_json reports HTTP and network failures via SystemExit.
        return None
    if not isinstance(profile, dict) or profile.get("success") is not True:
        return None
    data = profile.get("data")
    email = data.get("email") if isinstance(data, dict) else None
    if isinstance(email, str) and re.fullmatch(r"[^@\s]+@[^@\s]+", email) and email.isprintable():
        return email
    return None


def local_timezone() -> dt.tzinfo:
    """Системный часовой пояс пользователя (автоопределение).

    datetime.now().astimezone() даёт tzinfo с реальным смещением (включая DST на
    момент now) — этого достаточно для отображения времени сброса. Работает на
    macOS/Linux (читает /etc/localtime) и Windows. Не хардкодит пояс: у каждого
    пользователя — свой.
    """
    return dt.datetime.now().astimezone().tzinfo  # type: ignore[return-value]


def resolve_tz(tz_offset: float | None) -> dt.tzinfo:
    """Часовой пояс для отображения: --tz N (часы, дробное) либо системный.

    tz_offset=None → автоопределение системного пояса (default). N может быть
    дробным (Индия 5.5, Непал 5.75) и поддерживает DST-нестандартное смещение
    только как фиксированное offset-ZoneInfo; для DST-корректного именованного
    пояса — не задавайте --tz, пусть автоопределение берёт системный.
    """
    if tz_offset is None:
        return local_timezone()
    return dt.timezone(dt.timedelta(hours=tz_offset))


def fmt_ts(ms: int | None, tz: dt.tzinfo) -> str | None:
    """Unix-миллисекунды → 'YYYY-MM-DD HH:MM' в заданном поясе."""
    if not ms:
        return None
    moment = dt.datetime.fromtimestamp(ms / 1000, tz=tz)
    return moment.strftime("%Y-%m-%d %H:%M")


def fmt_countdown(ms: int | None) -> str | None:
    """Unix-миллисекунды сброса → 'через Xч Yм' (относительно сейчас)."""
    if not ms:
        return None
    now = dt.datetime.now(dt.timezone.utc).timestamp()
    remaining_s = max(0, ms / 1000 - now)
    hours = int(remaining_s // 3600)
    minutes = int((remaining_s % 3600) // 60)
    if hours >= 24:
        return f"через {hours // 24}д {hours % 24}ч"
    return f"через {hours}ч {minutes}м"


def limit_window_label(limit: dict) -> str:
    """Человекочитаемое окно лимита по полям type/unit/number.

    TOKENS_LIMIT размечено по константам из opencode-glm-quota. Остальное —
    по факту nextResetTime (если он есть), иначе сырые коды (расшифровки нет).
    """
    ltype = limit.get("type")
    unit = limit.get("unit")
    number = limit.get("number")
    raw = f"unit={unit}/number={number}" if unit is not None else ""
    if ltype == "TOKENS_LIMIT":
        if (unit, number) == TOKENS_LIMIT_5H:
            return "5-часовое окно"
        if (unit, number) == TOKENS_LIMIT_WEEKLY:
            return "недельное окно"
    # Для TIME_LIMIT и неизвестных комбинаций — пробуем вывести из nextResetTime.
    reset_ms = limit.get("nextResetTime")
    if reset_ms:
        now = dt.datetime.now(dt.timezone.utc).timestamp()
        span_h = (reset_ms / 1000 - now) / 3600
        if span_h <= 6:
            return f"5-часовое окно ({raw})" if raw else "5-часовое окно"
        if span_h >= 24 * 5:
            return f"недельное окно ({raw})" if raw else "недельное окно"
    return raw or "?"


def is_peak() -> bool:
    """Сейчас пиковое окно Z.AI (14:00-18:00 по времени штаба, UTC+8)?"""
    hq_offset = dt.timezone(dt.timedelta(hours=PEAK_UTC_OFFSET))
    now_at_hq = dt.datetime.now(hq_offset)
    start, end = PEAK_HOURS_UTC
    return start <= now_at_hq.hour < end


def progress_bar(pct: int, width: int = 20) -> str:
    """ASCII-прогрессбар: [████████░░░░░░░░░░░░] 40%."""
    filled = round(width * pct / 100)
    bar = "█" * filled + "░" * (width - filled)
    return f"[{bar}] {pct}%"


def _check_api_error(data: dict | None, context: str = "API") -> tuple[bool, dict]:
    """Проверка на ошибки API с унифицированным выводом.

    Возвращает (has_error, payload). Если есть ошибка - (True, {}),
    если всё хорошо - (False, payload_dict).
    """
    if data is None:
        print(f"{context} Error: ответ пуст — возможно неправильный API ключ")
        return True, {}

    payload = data.get("data", data)
    if not isinstance(payload, dict):
        print(f"{context} Error: неверный формат ответа")
        return True, {}

    if not payload.get("success", True):
        msg = payload.get("msg", "Unknown error")
        code = payload.get("code", "N/A")
        print(f"{context} Error (code {code}): {msg}")
        return True, {}

    return False, payload


def print_quota(data: dict | None, *, tz: dt.tzinfo) -> None:
    """Человекочитаемый вывод лимитов."""
    has_error, payload = _check_api_error(data, "Quota API")
    if has_error:
        return

    level = payload.get("level")
    if level:
        print(f"Тариф: {level.upper()}")
    if is_peak():
        print("⚠  Сейчас ПИКОВОЕ окно Z.AI (14:00-18:00 UTC+8 / 09:00-13:00 МСК) "
              "— лимиты жёстче.")
    print()

    limits = payload.get("limits") or []
    if not limits:
        print("Лимиты не вернулись — возможно пустое окно или изменился формат ответа")
        return

    for lim in limits:
        ltype = lim.get("type", "?")
        pct = int(lim.get("percentage", 0))
        reset_ms = lim.get("nextResetTime")

        if ltype == "TOKENS_LIMIT":
            title = "Модельные токены (главный пул — режет прогоны)"
        elif ltype == "TIME_LIMIT":
            title = "MCP-инструменты (web-search / web-reader / zread)"
        else:
            title = ltype

        print(f"▍ {title}")
        print(f"  {progress_bar(pct)}")
        extra = []
        if "remaining" in lim and "currentValue" in lim:
            extra.append(f"{lim['remaining']}/{lim['remaining'] + lim['currentValue']}")
        if "usage" in lim:
            extra.append(f"usage={lim['usage']}")
        if extra:
            print(f"  ({', '.join(extra)})")
        print(f"  окно: {limit_window_label(lim)}")
        reset_at = fmt_ts(reset_ms, tz)
        countdown = fmt_countdown(reset_ms)
        if reset_at:
            print(f"  сброс: {reset_at} ({countdown})")

        details = lim.get("usageDetails") or []
        for d in details:
            if d.get("usage"):
                print(f"    · {d.get('modelCode', '?')}: {d['usage']}")
        print()


def print_models(data: dict | None) -> None:
    """Расход токенов по моделям (опционально, --models)."""
    has_error, payload = _check_api_error(data, "Models API")
    if has_error:
        return

    items = payload.get("list") or payload.get("models") or payload.get("items") or []
    if not items:
        print("(расход по моделям пуст или формат ответа изменился)")
        print("сырой ответ — с --json")
        return
    print("Расход по моделям:")
    for item in items:
        name = item.get("modelCode") or item.get("model") or item.get("name", "?")
        usage = item.get("usage") or item.get("tokens") or item.get("totalTokens", 0)
        print(f"  · {name}: {usage}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Мониторинг квоты GLM Coding Plan (Z.AI). Standalone, только stdlib.")
    ap.add_argument("--key", help="API-ключ Coding Plan (иначе ./.env / auth.json / env)")
    ap.add_argument("--auth-path", type=Path, default=DEFAULT_AUTH_PATH,
                    help=f"путь к opencode auth.json (default: {DEFAULT_AUTH_PATH})")
    ap.add_argument("--dotenv-path", type=Path, default=DEFAULT_DOTENV_PATH,
                    help=f"путь к .env с ZAI_API_KEY/ZHIPU_API_KEY (default: {DEFAULT_DOTENV_PATH})")
    ap.add_argument("--platform", choices=PLATFORMS, default=DEFAULT_PLATFORM,
                    help="платформа: zai (api.z.ai) или zhipu (open.bigmodel.cn)")
    ap.add_argument("--tz", type=float, default=None,
                    help="часовой пояс для отображения времени сброса в часах "
                         "(default: системный пояс пользователя; дробные OK — "
                         "напр. 5.5 для Индии)")
    ap.add_argument("--models", action="store_true",
                    help="показать также расход токенов по моделям")
    ap.add_argument("--json", action="store_true",
                    help="вывести сырой JSON ответа (без форматирования)")
    args = ap.parse_args(argv)

    api_key = resolve_api_key(auth_path=args.auth_path, api_key=args.key,
                              platform=args.platform, dotenv_path=args.dotenv_path)
    endpoints = PLATFORMS[args.platform]

    quota = fetch_json(endpoints["quota"], api_key)
    email = account_email(endpoints["profile"], api_key) if "profile" in endpoints else None
    models = fetch_json(endpoints["models"], api_key) if args.models else None

    if args.json:
        # Единый объект: квота всегда, модели опционально. Раньше ранний
        # return в --json-ветке терял модели при --models --json (R3).
        payload = {"quota": quota if quota is not None else {"error": "пустой ответ"}}
        if "profile" in endpoints:
            payload["account_email"] = email
        if args.models:
            payload["models"] = (models if models is not None
                                 else {"error": "пустой ответ"})
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(f"=== {endpoints['name']} — квота Coding Plan ===\n")
    if "profile" in endpoints:
        print(f"Аккаунт: {email or 'email недоступен'}")
    print_quota(quota, tz=resolve_tz(args.tz))

    if args.models:
        print("=== Расход по моделям ===\n")
        print_models(models)

    return 0


if __name__ == "__main__":
    sys.exit(main())
