# pqc-mtu-bench

Мини-бенчмарк сравнивает X25519, ML-KEM-768 и X25519 + ML-KEM-768 при MTU
1500 и 576 байт. Расширенная серия проверяет ML-KEM-512 и ML-KEM-1024 по
отдельности и в гибриде с X25519. Для каждого режима считаются размеры трёх
сообщений, число UDP-дейтаграмм и оценка времени передачи. Вычислительное
время измеряется локально.

- [Теория обмена ключами и соединения](docs/THEORY.md)
- [Отчёт о работе и выводы](docs/WORK_REPORT.md)
- [Сводка сравнительного прогона всех семи режимов](results/node-reference/report.md)
- [Сетевая модель для всех семи режимов](results/model/report.md)

## Основной прогон на Python и liboqs

Нужны Python 3.11+, CMake, Git и C-компилятор. Пример для Linux из корня
проекта. Python-зависимости зафиксированы в [requirements.txt](requirements.txt).
Сборка размещается в каталоге проекта.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt

git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs .build/liboqs
cmake -S .build/liboqs -B .build/liboqs/build -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/.build/liboqs-install"
cmake --build .build/liboqs/build --parallel
cmake --install .build/liboqs/build
export OQS_INSTALL_PATH="$PWD/.build/liboqs-install"

make test-oqs
make bench
make report
```

Выбранный набор версий — liboqs 0.16.0, liboqs-python 0.16.0.2 и
cryptography 50.0.0. Фактически загруженные версии записываются
в `environment.json`. Бенчмарк выполняется последовательно. Параллельная
сборка библиотеки заканчивается до начала измерений.
[Сборка liboqs](https://github.com/open-quantum-safe/liboqs/tree/0.16.0) ·
[Python-обёртка 0.16.0.2](https://pypi.org/project/liboqs-python/0.16.0.2/)

По умолчанию замер выполняет 21 прогон по 400 измерений на операцию и
сохраняется в новом каталоге `results/v2`. Для повторного прогона задайте
свой каталог, чтобы сохранить предыдущие сырые данные.

```bash
make bench RESULTS=results/run-02
make report RESULTS=results/run-02

PYTHONPATH=src python -m pqcbench selftest --mode x25519 --mode x25519+ml-kem-768
PYTHONPATH=src python -m pqcbench bench --quick --output results/smoke
make model
```

`--quick` предназначен для проверки запуска. В короткой серии 95%-й
доверительный интервал по медианам прогонов остаётся пустым.
`make model` использует только стандартную библиотеку Python и строит
таблицы времени канала и размеров пакетов.

## Сравнительный прогон на Node.js

На стенде с Node.js 24.22.3 и OpenSSL 3.5.9 проверены семь конфигураций
того же трёхсообщенческого сценария. Это отдельная реализация с собственными
библиотечными затратами. Стороны выполняются внутри одного процесса Node.js.
[Криптографический API Node.js 24](https://nodejs.org/docs/latest-v24.x/api/crypto.html)

```bash
node scripts/reference-bench.cjs results/reference-02
make report RESULTS=results/reference-02
```

## Файлы результатов

| Файл | Содержимое |
|---|---|
| `raw.csv` | Наносекунды каждой операции, режим, прогон и номер измерения |
| `environment.json` | Версии, аппаратная среда, список операций и параметры запуска |
| `summary.csv` | Медиана прогонов, IQR, p95, стандартное отклонение и ДИ 95% |
| `channel.csv` | Оценка для каждого сообщения, суммарное время, пакетность и допустимость |
| `channel.svg` | График расчётного времени канала |
| `report.md` | Таблицы для чтения и ссылки на данные |

В репозитории лежат [модель канала](results/model/report.md),
[замеры семи режимов на Node.js](results/node-reference/report.md) и
[локальный замер X25519 на Python](results/x25519-local/report.md).
Первоначальные `results/*.csv`, [report.pdf](docs/report.pdf) и
[summary.pdf](docs/summary.pdf) относятся к старой версии с двумя сообщениями.
Цель `make legacy-pdf` пересобирает эти документы из прежних LaTeX-таблиц
при наличии XeLaTeX.
# pqc-mtu-bench
# pqc-mtu-bench
