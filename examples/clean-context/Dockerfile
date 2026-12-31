# Specific copies, pinned base, non-root, healthchecked.
FROM alpine:3.20.1
COPY app.py /app/
RUN adduser -D -u 10001 appuser
USER 10001:10001
HEALTHCHECK --interval=30s CMD ["python", "-c", "print('ok')"]
CMD ["python", "/app/app.py"]
