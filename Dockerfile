# The control plane. Agents need the host's GPU driver and are installed natively.
FROM python:3.13-slim
COPY . /src
RUN pip install --no-cache-dir "/src[server]" && rm -rf /src \
 && useradd --system --home-dir /var/lib/flamejob --create-home flamejob
USER flamejob
VOLUME /var/lib/flamejob
EXPOSE 8443 9443
ENTRYPOINT ["flamejobd"]
