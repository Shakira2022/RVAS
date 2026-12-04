FROM node:20-alpine
WORKDIR /app
COPY visitor-service/package.json ./package.json
RUN npm install
COPY visitor-service/tsconfig.json ./tsconfig.json
COPY visitor-service/src ./src
RUN npx tsc -p tsconfig.json
EXPOSE 4002
CMD ["node", "dist/server.js"]
