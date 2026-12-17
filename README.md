# zai-limits

**Мониторинг квоты GLM Coding Plan (Z.AI)** — Python-CLI, только стандартная библиотека. Показывает тариф, прогресс-бары по пулам (модельные токены + MCP-инструменты), время сброса и обратный отсчёт, предупреждение о пиковом окне.

## 🙏 Благодарность и происхождение

Контракт endpoint'ов мониторинга Z.AI и сама идея quota-монитора взяты из
community-плагина **[`opencode-glm-quota`](https://github.com/guyinwonder168/opencode-glm-quota)**
автора **guyinwonder168** (лицензия MIT). Этот пакет — независимый Python-порт
под той же лицензией (MIT). Спасибо автору за разведку недокументированного
контракта Z.AI — без его работы этот порт был бы невозможен.

Оригинальный endpoint-контракт: [`src/api/endpoints.ts`](https://github.com/guyinwonder168/opencode-glm-quota/blob/main/src/api/endpoints.ts).

## Установка

```bash
pip install zai-limits          # из PyPI (после публикации)
pip install git+https://github.com/axisrow/zai-limits.git   # из git
pip install .                  # из локального клона
```

Зависимостей нет — только стандартная библиотека Python ≥ 3.12.

## Использование

```bash
zai-limits                      # квота (лимиты + сброс)
zai-limits --json               # сырой JSON ответа
zai-limits --models             # + расход токенов по моделям
zai-limits --key sk-...         # свой ключ вместо auth.json
zai-limits --platform zhipu     # платформа Zhipu (open.bigmodel.cn)
zai-limits --tz 8               # часовой пояс для времени сброса (по умолчанию — системный пояс пользователя)
```

```
=== Z.AI (api.z.ai) — квота Coding Plan ===
Аккаунт: ab****cd@example.org

Тариф: MAX

▍ Модельные токены (главный пул — режет прогоны)
  [███░░░░░░░░░░░░░░░░░] 15%
  окно: 5-часовое окно
  сброс: 2026-07-22 15:58 (через 0ч 27м)

▍ MCP-инструменты (web-search / web-reader / zread)
  [██░░░░░░░░░░░░░░░░░░] 9%
  ...
```

Для Z.AI поле `account_email` в `--json` содержит адрес в том виде, в котором его возвращает сервис. Если профиль недоступен, поле равно `null`.

## Ключ API

Источники (по приоритету):

1. `--key sk-...` — явный аргумент
2. `./.env` (или путь из `--dotenv-path`) — `ZAI_API_KEY=...` / `ZHIPU_API_KEY=...`,
   формат `KEY=value` построчно
3. `~/.local/share/opencode/auth.json` → `zai-coding-plan.key` / `zhipu-coding-plan.key`
4. системный env, **по платформе**: `ZAI_API_KEY` (для `--platform zai`), `ZHIPU_API_KEY` (для `--platform zhipu`)

`./.env` стоит выше `auth.json` и системного env — удобно, когда системная
переменная `ZAI_API_KEY` уже занята другим инструментом (например, отдельным
прокси/интеграцией) и обновляется независимо: положите актуальный ключ
zai-limits в `./.env`, не трогая системный env.

Ключ выбирается **строго по платформе** — credential одной платформы никогда не
уходит на origin другой (см. `resolve_api_key`). Generic OAuth-провайдеры
(`openai`/`glm`, поле `access`) не используются как ключ Coding Plan.

## Endpoint'ы

Недокументированы Z.AI публично; найдены реверс-инжинирингом (см. благодарность):

```
GET https://api.z.ai/api/monitor/usage/quota/limit    ← лимиты / сброс / %
GET https://api.z.ai/api/monitor/usage/model-usage    ← расход по моделям
GET https://api.z.ai/api/monitor/usage/tool-usage     ← MCP-инструменты
```

CN-аналог: `https://open.bigmodel.cn/api/monitor/usage/...`. Auth — голый ключ
в `Authorization` (без префикса `Bearer`).

## Безопасность

- **Redirect-safety**: `_NoAuthRedirectHandler` снимает `Authorization`/`Cookie`
  перед любым редиректом — ключ Coding Plan не утекает на кросс-хост/HTTP.
- **Platform-aware credentials**: ключ и env выбираются строго по `--platform`.

## Лицензия

MIT — см. [LICENSE](LICENSE). Содержит благодарность оригинальному автору
endpoint-контракта (guyinwonder168, `opencode-glm-quota`, MIT).
