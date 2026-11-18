FROM node:24-alpine AS build
WORKDIR /app
ARG VITE_NODES=http://localhost:5001,http://localhost:5002,http://localhost:5003
ENV VITE_NODES=$VITE_NODES
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
