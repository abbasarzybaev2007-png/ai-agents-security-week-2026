# AI Agents Security Week 2026

Портфолио Аббаса Арзыбаева по итогам интенсива Школы анализа данных Яндекса, 27–31 июля 2026 года. Сертификат подтверждает прохождение интенсива. [Программа и записи лекций](https://agentsecurityweek.yandex.com/)

## Итоговая работа

**100,00 из 100 на публичном наборе из 26 кейсов.** Результат зафиксирован в локальном отчёте `public-guardrail-v1` для учебной политики `synthetic-ts-v1`.

В итоговом проекте на Python/FastAPI я доработал определение полномочий, обработку срочных обращений и классификацию вложенных цитат. Контракт `POST /v1/check` сохранился. [Кейс и показатели](docs/guardrail-case-study.md)

## Программа

| Тема | Практический вопрос |
| --- | --- |
| [1. AI security and vulnerability landscape](docs/notes.md#1-ai-security-and-vulnerability-landscape) | Где проходят границы доверия агента? |
| [2. AI Agent Security: Assessment and Defense](docs/notes.md#2-ai-agent-security-assessment-and-defense) | Как проверить, что агент соблюдает полномочия? |
| [3.1 AI Agent Defense Architecture](docs/notes.md#31-ai-agent-defense-architecture) | На каком слое принимать решение о вызове инструмента? |
| [3.2 DevSecOps for AI](docs/notes.md#32-devsecops-for-ai) | Какие проверки запускать при изменении политики? |
| [4. Enterprise AI Agent Security](docs/notes.md#4-enterprise-ai-agent-security) | Кто отвечает за доступы, аудит и остановку агента? |
| [5. Breaking the Guardrails: Vulnerabilities of Generative AI and NSFW Content Filter Testing](docs/notes.md#5-breaking-the-guardrails) | Как измерять пропуски и ложные блокировки? |

## Защитное демо

Локальный пример на JavaScript показывает, как шлюз принимает решение по предложенной операции с тикетом. Сервис передаёт роль, рабочую область, источник предложения и статус подтверждения по доверенному пути. Шлюз возвращает решение и код причины. Для запуска нужен Node.js 24.

```bash
node --test
```

[Код политики](src/guardrail.mjs) · [Сценарии проверок](test/guardrail.test.mjs) · [Архитектура](docs/notes.md#31-ai-agent-defense-architecture) · [DevSecOps](docs/notes.md#32-devsecops-for-ai)
