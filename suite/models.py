from django.db import models


class Author(models.Model):
    name = models.CharField(max_length=32)
    best_friends = models.ManyToManyField("self", blank=True)


class Item(models.Model):
    code = models.CharField(max_length=32)
    active = models.BooleanField(default=True)
    text = models.CharField(max_length=64, default="")
    author = models.ForeignKey(Author, null=True, on_delete=models.CASCADE)
