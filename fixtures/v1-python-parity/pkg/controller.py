from pkg.model import Item
from pkg.view import render


def show():
    return render(Item())
