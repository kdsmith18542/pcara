def outer(flag):
    if flag:
        pass

    def inner(values):
        result = 0
        for value in values:
            if value:
                result += value
        return result

    exec("x = 1")
    return inner


async def async_function(value):
    if value:
        return value
    return None
