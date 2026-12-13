# -*- coding: utf-8 -*-
"""Cek konektivitas massal target online dari B200. Output: yang HIDUP (status != 000)."""
import concurrent.futures as cf
import requests

URLS = [
    "http://testphp.vulnweb.com", "http://testasp.vulnweb.com", "http://testaspnet.vulnweb.com",
    "http://testhtml5.vulnweb.com", "http://rest.vulnweb.com", "http://angular.testinvicti.com",
    "http://graphql.testinvicti.com", "http://vulnapi.testinvicti.com", "http://php.testsparker.com",
    "https://demo.testfire.net", "http://zero.webappsecurity.com", "http://crackme.cenzic.com",
    "http://www.webscantest.com", "https://ginandjuice.shop", "https://ginandjuice.shop/catalog",
    "http://vulnweb.rootbrain.com", "https://hackyourselffirst.troyhunt.com", "https://pentest-ground.com",
    "https://juice-shop.herokuapp.com", "https://bwapp.hakhub.net", "https://dvwa.co.uk",
    "https://openvaultbank.com", "https://duckstore.app", "https://google-gruyere.appspot.com",
    "https://public-firing-range.appspot.com", "https://xss-game.appspot.com",
    "https://public-firing-range.appspot.com/reflected/index.html",
    "https://public-firing-range.appspot.com/redirect/index.html",
    "https://public-firing-range.appspot.com/dom/index.html",
    "https://public-firing-range.appspot.com/escape/index.html",
    "https://public-firing-range.appspot.com/leakedcookie/index.html",
    "https://public-firing-range.appspot.com/cors/index.html",
    "https://httpbin.org", "http://neverssl.com", "https://reqres.in",
    "https://jsonplaceholder.typicode.com", "https://fakestoreapi.com", "https://dummyjson.com",
    "https://swapi.dev", "https://pokeapi.co", "https://postman-echo.com",
    "https://3des.badssl.com", "https://null.badssl.com", "https://expired.badssl.com",
    "https://self-signed.badssl.com", "https://http.badssl.com", "https://hsts.badssl.com",
    "https://mixed.badssl.com", "https://dh480.badssl.com", "https://rc4.badssl.com",
]

def check(u):
    try:
        r = requests.get(u, timeout=10, allow_redirects=True, verify=False,
                         headers={"User-Agent": "Mozilla/5.0 (SecurityResearch; authorized-lab-test)"})
        return (u, r.status_code, len(r.text))
    except Exception as e:
        return (u, 0, str(e)[:40])

requests.packages.urllib3.disable_warnings()
with cf.ThreadPoolExecutor(max_workers=20) as ex:
    res = list(ex.map(check, URLS))

alive = [u for u, st, _ in res if st and st != 0]
dead = [(u, info) for u, st, info in res if not st or st == 0]
print("=== ALIVE (%d) ===" % len(alive))
for u in alive:
    print(u)
print("\n=== DEAD (%d) ===" % len(dead))
for u, info in dead:
    print(u, "|", info)
