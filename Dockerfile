# The sov website image: runs `sov site`, which compiles website/site.hydra into a
# one-piece system, signs it with a key created inside the container, and serves it.
FROM node:22-alpine
RUN apk add --no-cache git
WORKDIR /opt/sov
COPY package.json LICENSE README.md ./
COPY bin bin
COPY src src
COPY ui ui
COPY pieces pieces
COPY website website
ENV SOV_CACHE=/opt/sov-cache
RUN node bin/sov kernel && chmod -R a+rX /opt/sov-cache
USER node
ENV SOV_HOME=/tmp/sov-site SOV_SITE_HOSTS=localhost
EXPOSE 8080
HEALTHCHECK CMD wget -qO- http://127.0.0.1:8080/.sov/health >/dev/null || exit 1
CMD ["node", "bin/sov", "site", "--port", "8080", "--bind", "0.0.0.0"]
