FROM nginx:latest
LABEL MAINTAINER=diego@legitsecurity.com
RUN apt-get update && apt-get install -y wget 
EXPOSE 22
WORKDIR ./app
USER root
