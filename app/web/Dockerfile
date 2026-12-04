FROM node:20-alpine
WORKDIR /app
ARG NEXT_PUBLIC_API_URL=http://localhost:8080
ENV NEXT_PUBLIC_API_URL=${NEXT_PUBLIC_API_URL}
ENV NEXT_TELEMETRY_DISABLED=1
COPY app/web/package.json ./package.json
RUN npm install
COPY app/web ./
RUN npm run build
EXPOSE 3000
CMD ["npm", "run", "start"]
