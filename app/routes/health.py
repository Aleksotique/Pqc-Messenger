from flask_restful import Resource


class HealthResource(Resource):

    def get(self):
        return {
            "status": "ok",
            "service": "pqc-messenger"
        }, 200