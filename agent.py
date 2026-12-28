import argparse,csv,json
WEIGHTS={'source':25,'destination':25,'application':30,'logging':10,'profile':10}
def analyze(rows):
 out=[]
 for r in rows:
  if r.get('action','').lower()!='allow' or r.get('disabled','').lower()=='yes': continue
  indicators=[k for k in ('source','destination','application') if r.get(k,'').lower()=='any']
  if r.get('log_end','').lower()=='no': indicators.append('logging')
  if r.get('security_profile','').lower()=='no': indicators.append('profile')
  unknown=[k for k in ('source','destination','application','log_end','security_profile') if not r.get(k,'')]
  score=sum(WEIGHTS[k] for k in indicators)
  out.append({'rule':r.get('name','unnamed'),'score':score,'risk':'high' if score>=70 else 'medium' if score>=40 else 'low','indicators':indicators,'unknown_fields':unknown,'advisory':'Validate scope, logging and security profiles with the policy owner.'})
 return out
def main():
 a=argparse.ArgumentParser(); a.add_argument('csv'); args=a.parse_args()
 with open(args.csv,encoding='utf-8',newline='') as f: print(json.dumps(analyze(csv.DictReader(f)),indent=2))
if __name__=='__main__': main()
