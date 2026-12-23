FROM oven/bun:1

WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0

# The store server has no npm dependencies. Copy only the runtime files so
# databases, env files, tests, and docs never enter the image.
COPY package.json ./
COPY license-server/accounts.js license-server/admin.js license-server/email.js license-server/server.js license-server/stripe.js license-server/whitelist.js ./license-server/
COPY site ./site
COPY mod/build/libs/bazaar-radar-1.0.0.jar ./mod/build/libs/bazaar-radar-1.0.0.jar

EXPOSE 4790
CMD ["bun", "license-server/server.js"]
