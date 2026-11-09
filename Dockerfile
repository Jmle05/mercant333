FROM php:8.2-apache

# Desactivar mpm_event u otros conflictos y habilitar mpm_prefork
RUN a2dismod mpm_event mpm_worker || true \
    && a2enmod mpm_prefork

# Copiar los archivos del proyecto al directorio web
COPY . /var/www/html/

# Ajustar permisos para Apache
RUN chown -R www-data:www-data /var/www/html
