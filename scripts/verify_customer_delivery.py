#!/usr/bin/env python3
"""Read-only customer acceptance probe. No credentials, writes or retries."""
import json, hashlib, urllib.request, urllib.error, datetime as dt, sys
BASE = 'https://intel.cyberdudebivash.com'
PATHS = ['/api/health', '/api/feed.json', '/api/v1/intel/latest.json']
MAX_BYTES = 1024 * 1024
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def unique_object(pairs):
    result = {}
    for k, v in pairs:
        if k in result: raise ValueError('duplicate JSON key')
        result[k] = v
    return result

def invalid_constant(value):
    raise ValueError('nonstandard JSON constant')

def fetch(path):
    opener = urllib.request.build_opener(NoRedirect())
    req = urllib.request.Request(BASE + path, headers={'Accept':'application/json','Accept-Encoding':'identity','User-Agent':'CDB-customer-acceptance/1'})
    with opener.open(req, timeout=15) as r:
        if r.status != 200: raise ValueError('unexpected HTTP status')
        if r.headers.get_content_type() != 'application/json': raise ValueError('unexpected content type')
        body = r.read(MAX_BYTES+1)
    if len(body)>MAX_BYTES: raise ValueError('response exceeds bounded limit')
    return json.loads(body.decode('utf-8'), object_pairs_hook=unique_object, parse_constant=invalid_constant), {'http':200,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}

def timestamp(value):
    if not isinstance(value,str): raise ValueError('missing generation timestamp')
    t=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
    if t.tzinfo is None: raise ValueError('generation timestamp missing timezone')
    return t.astimezone(dt.timezone.utc)

def evaluate(health, feed, latest, now):
    intel=health['intelligence']; generation=timestamp(intel['generated_at'])
    age=(now-generation).total_seconds()
    if health.get('status')!='ok' or intel.get('status')!='fresh' or not 0<=age<=21600:
        raise ValueError('health or six-hour freshness contract not satisfied')
    sets=[]; counts=[]
    for body in (feed,latest):
        if timestamp(body['generated_at'])!=generation: raise ValueError('generation mismatch')
        rows=body['items']; count=body['count']
        if not isinstance(rows,list) or not rows or type(count) is not int or count!=len(rows): raise ValueError('empty or mismatched inventory')
        ids=[r['id'] for r in rows]
        if any(not isinstance(x,str) or not x.strip() for x in ids) or len(set(ids))!=len(ids): raise ValueError('missing or duplicate advisory ID')
        sets.append(set(ids)); counts.append(count)
    # The anonymous /api/health projection (view "public") withholds the inventory count (restricted-surface policy). Parity then rests on the two
    # served feeds agreeing with each other and with the health generation above; any other view must still carry advisory_count and match it.
    anonymous = health.get('view') == 'public'
    if anonymous:
        basis = 'WITHHELD_BY_ANONYMOUS_HEALTH_VIEW'
        count_ok = counts[0] == counts[1]
    else:
        basis = 'HEALTH_VIEW_ADVISORY_COUNT'
        count_ok = counts == [health['advisory_count']]*2
    if not count_ok or sets[0]!=sets[1]:
        raise ValueError('public inventory parity requires review')
    return {'generation':generation.isoformat(),'age_seconds':int(age),'hard_expiry':(generation+dt.timedelta(hours=6)).isoformat(),'count':counts[0],'unique_ids':counts[0],'same_generation':True,'same_id_set':True,'health_count_basis':basis}

def main():
    evidence={}; bodies=[]
    try:
        for path in PATHS:
            body,meta=fetch(path); bodies.append(body); evidence[path]=meta
        result=evaluate(*bodies,dt.datetime.now(dt.timezone.utc))
        print(json.dumps({'verdict':'PUBLIC_PARITY_PASS_NOT_COMMERCIAL_RELEASE_GO','responses':evidence,**result},indent=2)); return 0
    except urllib.error.HTTPError as exc:
        print(json.dumps({'verdict':'HOLD','http_error':exc.code,'responses':evidence})); return 1
    except (OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
        print(json.dumps({'verdict':'HOLD','error_type':type(exc).__name__,'reason':str(exc)[:200],'responses':evidence})); return 1
if __name__=='__main__': sys.exit(main())
