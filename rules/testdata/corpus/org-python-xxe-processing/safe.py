from lxml import etree
def parse(data):
    return etree.fromstring(data, etree.XMLParser(resolve_entities=False, no_network=True))
