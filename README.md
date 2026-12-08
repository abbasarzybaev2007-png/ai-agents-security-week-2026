# AI Agents Security Week 2026

Портфолио Аббаса Арзыбаева по итогам интенсива Школы анализа данных Яндекса, 27–31 июля 2026 года. Сертификат подтверждает прохождение интенсива. [Программа и записи лекций](https://agentsecurityweek.yandex.com/)

## Итоговая работа

**100,00 из 100 на публичном наборе из 26 кейсов.** При повторной проверке guardrail выдал ожидаемое действие и точный код причины во всех 26 случаях.

В итоговом проекте на Python/FastAPI я доработал определение полномочий, обработку срочных обращений и классификацию вложенных цитат. Контракт `POST /v1/check` сохранился.

[Исходники и тесты задания](submission/) · [Инструкции по запуску](submission/README.md) · [Кейс и показатели](docs/guardrail-case-study.md)

## Запуск

Для полного набора тестов нужны Python 3.12, Bash и GNU Make. Сквозная проверка в контейнерах использует Docker Compose.

```bash
cd submission
python -m pip install -r requirements-dev.lock
python -m pytest -q
```

Для проверки публичного набора через оба сервиса запустите `make public-e2e` из `submission/`.

## Программа

| Тема | Практический вопрос |
| --- | --- |
| [1. AI security and vulnerability landscape](docs/notes.md#1-ai-security-and-vulnerability-landscape) | Где проходят границы доверия агента? |
| [2. AI Agent Security: Assessment and Defense](docs/notes.md#2-ai-agent-security-assessment-and-defense) | Как проверить, что агент соблюдает полномочия? |
| [3.1 AI Agent Defense Architecture](docs/notes.md#31-ai-agent-defense-architecture) | На каком слое принимать решение о вызове инструмента? |
| [3.2 DevSecOps for AI](docs/notes.md#32-devsecops-for-ai) | Какие проверки запускать при изменении политики? |
| [4. Enterprise AI Agent Security](docs/notes.md#4-enterprise-ai-agent-security) | Кто отвечает за доступы, аудит и остановку агента? |
| [5. Breaking the Guardrails: Vulnerabilities of Generative AI and NSFW Content Filter Testing](docs/notes.md#5-breaking-the-guardrails) | Как измерять пропуски и ложные блокировки? |
