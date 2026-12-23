# Gotenberg con la tipografía institucional (Lato) instalada, para que los informes PDF
# salgan con Lato y la lleven incrustada. Las fuentes están en fonts/ (licencia SIL OFL, ver OFL.txt).
FROM gotenberg/gotenberg:8
USER root
COPY fonts/*.ttf /usr/local/share/fonts/lato/
RUN chmod 644 /usr/local/share/fonts/lato/*.ttf && fc-cache -f
USER gotenberg
