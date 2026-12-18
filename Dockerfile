FROM node:22-alpine
WORKDIR /app
COPY package.json server.js mail.js ngw.js ./
COPY public ./public
ENV DATA_DIR=/data PORT=3000
VOLUME /data
EXPOSE 3000
USER node
CMD ["node", "server.js"]
