# SODE lab tools image: Python plus the Sigma rule converter and rule checker.
FROM python:3.13-slim
RUN pip install --no-cache-dir pysigma==2.4.0 sigma-cli==4.1.2 pysigma-backend-elasticsearch==2.2.0

# The rule checker ("sigma check") compares a rule's tags with two public
# lists, MITRE ATT&CK and MITRE D3FEND. They are put into the image here, so
# that the checker does not download them (about 55 MB) at every run.
# ATT&CK is fixed at one version. See tools/tag_data.py.
COPY tag_data.py /opt/sode/tag_data.py
RUN python /opt/sode/tag_data.py --build

WORKDIR /lab
