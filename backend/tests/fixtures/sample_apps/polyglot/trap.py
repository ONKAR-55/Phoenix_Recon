# Static analysis MUST NEVER execute this module!
raise RuntimeError("TRAP: imported Python code must never be executed")


class BaseHandler:
    pass


class DataHandler(BaseHandler):
    async def fetch_data(self, item_id: int, limit: int = 10) -> dict:
        return helper_compute(item_id, limit)


def helper_compute(a: int, b: int = 1) -> dict:
    dispatch = {"x": lambda: a + b}
    return dispatch["x"]()
