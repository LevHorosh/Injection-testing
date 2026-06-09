FROM php:8.2-fpm-alpine

RUN apk add --no-cache \
        bash \
        curl \
        icu-dev \
        libzip-dev \
        mariadb-connector-c-dev \
    && docker-php-ext-install pdo_mysql \
    && apk del icu-dev libzip-dev

WORKDIR /var/www/html

