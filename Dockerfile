FROM python:3.14-bookworm as base
FROM base as builder
RUN mkdir /install
WORKDIR /install
COPY requirement.txt /requirement.txt
RUN pip install --prefix=/install -r /requirement.txt

FROM golang:1.26-alpine AS go-build-env
RUN go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

FROM base
COPY --from=builder /install /usr/local
COPY --from=go-build-env /go/bin/dnsx /usr/local/bin/dnsx
RUN mkdir -p /app/agent
ENV PYTHONPATH=/app
COPY agent /app/agent
RUN curl -fsSL -o /app/agent/wordlists/2m_list.txt https://raw.githubusercontent.com/danielmiessler/SecLists/efeb38808c7e1cb784328e1d8025a9d0e3753c30/Discovery/DNS/dns-Jhaddix.txt && echo "7f385b5e3de7a7fb82869583bef349c16b2c5977e43fdeb2a5af940796b8009f  /app/agent/wordlists/2m_list.txt" | sha256sum -c -
COPY ostorlab.yaml /app/agent/ostorlab.yaml
WORKDIR /app
CMD ["python", "/app/agent/dnsx_agent.py"]
