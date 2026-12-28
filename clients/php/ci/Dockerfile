# The image scripts/check.sh runs the PHP gate client in when the machine has no PHP 8.4+ with ext-sodium and Composer
# (the CI workflow client-php builds it too and runs clients/php/ci.sh inside, so the image is checked on every pull
# request). The newest stable PHP, pinned by digest; Dependabot (`docker`, /clients/php/ci) moves the pins.
FROM composer:2.11.3@sha256:7300b1d7254fa3d1db0d6b30f006f7898fc768f28db6720607cb66e59566032f AS composer

FROM php:8.6.1-cli-trixie@sha256:a0db6ef9e38b73a8f87ea30c1797bbb7425f4213488c98d43a25d989916b0a50
# unzip: Composer unpacks the dist archives with it (the image has no zip extension). mbstring: PHPUnit needs it, and
# the official 8.6 image no longer builds it in (the library itself does not use it). sodium, curl and json are part of
# the image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends unzip libonig-dev \
    && docker-php-ext-install -j"$(nproc)" mbstring \
    && apt-get purge -y --auto-remove libonig-dev \
    && apt-get install -y --no-install-recommends libonig5 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=composer /usr/bin/composer /usr/local/bin/composer
