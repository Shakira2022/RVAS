FROM node:20-alpine
WORKDIR /app
COPY user-service/package.json ./package.json
RUN npm install
COPY user-service/tsconfig.json ./tsconfig.json
COPY user-service/src ./src
RUN npx tsc -p tsconfig.json
EXPOSE 4001
CMD ["node", "dist/server.js"]
