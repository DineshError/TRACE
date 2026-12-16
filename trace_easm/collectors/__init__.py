"""Collectors produce one observations dict per scan, in the same shape for
lab replays and live scans, so every engine works on both.

Shape:
  ct:      [{id, sans[], issuer, not_before}]
  dns:     {host: {A[], CNAME?, CNAME_target_status?, MX?, NS?, TXT?, status}}
  rdap:    {apex: {registrant_org, ns[]}}
  asn:     {ip: {asn, org, prefix}}
  http:    {host: {status, headers{}, title, html, favicon_mmh3, robots, scripts[], package_hint?}}
  js:      {url: text}
  banners: {host: {port: banner}}
  ports:   {host: [port, ...]}
  archive: [url, ...]
  probes:  {host: {path: {status, body}}}
"""
