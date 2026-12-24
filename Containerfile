FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY verifcrypto ./verifcrypto
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/verif-labs/VerifCrypto"
LABEL org.opencontainers.image.description="VerifCrypto Python wheel distribution"
COPY --from=build /wheels /wheels
