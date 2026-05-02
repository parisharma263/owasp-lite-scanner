class BaseScanner:
    def __init__(self, target):
        self.target = target

    def scan(self):
        raise NotImplementedError("Each scanner must implement its own scan method.")

    def get_results(self):
        return {
            "name": self.__class__.__name__,
            "findings": [],
            "severity": "",
            "owasp_category": ""
        }
