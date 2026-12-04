FROM node:20-alpine
WORKDIR /app
COPY soc-service/package.json ./package.json
RUN npm install --omit=dev
COPY soc-service/src ./src
ENV NODE_ENV=production
EXPOSE 4004
CMD ["npm", "start"]


