FROM node:20-alpine
WORKDIR /app
COPY access-service/package.json ./package.json
RUN npm install
COPY access-service/tsconfig.json ./tsconfig.json
COPY access-service/src ./src
RUN npx tsc -p tsconfig.json
EXPOSE 4003
CMD ["node", "dist/server.js"]
