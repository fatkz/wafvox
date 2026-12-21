ARG NODE_IMAGE
FROM ${NODE_IMAGE} AS deps
WORKDIR /web
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund

FROM deps AS build
COPY . .
RUN npm run -s build && chmod -R a+rX .next/standalone .next/static public server.mjs

FROM ${NODE_IMAGE} AS panel
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=8443
WORKDIR /app
COPY --from=build /web/.next/standalone ./
COPY --from=build /web/.next/static ./.next/static
COPY --from=build /web/public ./public
COPY --from=build /web/server.mjs ./server.mjs
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["node", "server.mjs"]
CMD ["serve"]
