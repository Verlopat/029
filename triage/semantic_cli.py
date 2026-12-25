import json,sys
from slither.slither import Slither
from triage.semantic import facts
if __name__=='__main__':
    print(json.dumps(facts(Slither(sys.argv[1]))))
