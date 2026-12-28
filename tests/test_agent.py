import unittest
from agent import analyze
def row(**kw):
 r=dict(name='r',action='allow',source='any',destination='any',application='any',log_end='no',security_profile='no',disabled='no'); r.update(kw); return r
class Tests(unittest.TestCase):
 def test_high(self): self.assertEqual(analyze([row()])[0]['score'],100)
 def test_deny(self): self.assertEqual(analyze([row(action='deny')]),[])
 def test_disabled(self): self.assertEqual(analyze([row(disabled='yes')]),[])
 def test_unknown(self): self.assertIn('log_end',analyze([row(log_end='')])[0]['unknown_fields'])
 def test_low(self): self.assertEqual(analyze([row(source='trusted',destination='web',application='web',log_end='yes',security_profile='yes')])[0]['risk'],'low')
